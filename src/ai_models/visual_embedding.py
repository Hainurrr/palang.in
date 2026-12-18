"""Intel OpenVINO visual embedding pipeline for polymorphic HTML and stealth detection.

Extracts compact L2-normalized visual embeddings from sandbox screenshots using either:
1. `LightweightVisualEmbedder` (`backbone="lightweight"`): deterministic, offline-ready
   structured spatial-color-edge PyTorch vision encoder exported to ONNX and OpenVINO IR
   (`FP32` / `FP16`), with a mathematical-parity pure-NumPy fallback.
2. `MobileNetV3SmallEmbedder` (`backbone="mobilenet_v3_small"`): pretrained
   `torchvision.models.mobilenet_v3_small` feature extractor (classification head removed,
   channel-centered L2-normalized orthogonal projection) exported to ONNX and OpenVINO IR
   (`FP32` / `FP16` + optional NNCF `INT8`), with graceful fallback to the deterministic
   embedder when IR artifacts are unavailable.

Computes pairwise cosine similarity across captured screenshots to flag polymorphic
gambling clones (distinct `html_sha256` with high visual similarity >= threshold) and
stealth domains masked under benign domain names.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np
import torch
import torch.nn as nn
from PIL import Image, ImageDraw

from src.ai_models.openvino_env import ensure_openvino
from src.data_prep.fetch_negatives import DEFAULT_CONFIG_PATH, load_settings

DEFAULT_IMAGE_SIZE = 128
DEFAULT_MOBILENET_IMAGE_SIZE = 224
DEFAULT_EMBEDDING_DIM = 128
DEFAULT_SIM_THRESHOLD = 0.85
MOBILENET_V3_SMALL_FEATURE_DIM = 576
SUPPORTED_BACKBONES: tuple[str, ...] = ("lightweight", "mobilenet_v3_small")
SUPPORTED_PRECISIONS: tuple[str, ...] = ("fp16", "fp32", "int8")

_IMAGENET_MEAN = (0.485, 0.456, 0.406)
_IMAGENET_STD = (0.229, 0.224, 0.225)

# Fixed opponent-color & Sobel/Laplacian filter banks shared cleanly by PyTorch and NumPy.
_OPPONENT_COLOR_WEIGHT = np.array(
    [
        [0.299, 0.587, 0.114],      # Luminance
        [0.707, -0.707, 0.0],       # Red - Green
        [-0.408, -0.408, 0.816],    # Blue - Yellow
        [0.408, -0.816, 0.408],     # Magenta - Green
    ],
    dtype=np.float32,
)
_LUM_WEIGHT = np.array([0.299, 0.587, 0.114], dtype=np.float32)

_EDGE_KERNELS = np.array(
    [
        [[-1.0, 0.0, 1.0], [-2.0, 0.0, 2.0], [-1.0, 0.0, 1.0]],     # Sobel X
        [[-1.0, -2.0, -1.0], [0.0, 0.0, 0.0], [1.0, 2.0, 1.0]],     # Sobel Y
        [[0.0, 1.0, 2.0], [-1.0, 0.0, 1.0], [-2.0, -1.0, 0.0]],     # Diag +45
        [[-2.0, -1.0, 0.0], [-1.0, 0.0, 1.0], [0.0, 1.0, 2.0]],     # Diag -45
    ],
    dtype=np.float32,
) / 4.0

_LAP_KERNEL = np.array(
    [[0.0, 1.0, 0.0], [1.0, -4.0, 1.0], [0.0, 1.0, 0.0]],
    dtype=np.float32,
) / 4.0


def _build_orthogonal_projection(in_dim: int = 168, out_dim: int = 128, seed: int = 42) -> np.ndarray:
    rng = np.random.default_rng(seed)
    mat = rng.standard_normal((in_dim, out_dim))
    q, _ = np.linalg.qr(mat, mode="reduced")
    return q.T.astype(np.float32)


def _normalize_backbone(backbone: str | None) -> str:
    norm = str(backbone or "lightweight").strip().lower()
    if norm not in SUPPORTED_BACKBONES:
        raise ValueError(
            f"Backbone visual tidak didukung: {backbone!r}. Pilih salah satu dari {SUPPORTED_BACKBONES}."
        )
    return norm


class LightweightVisualEmbedder(nn.Module):
    """Deterministic structured spatial-color-edge visual embedder for OpenVINO IR."""

    FEATURE_DIM = 168  # 64 opponent + 12 quad mean + 12 quad var + 64 edge + 16 laplacian

    def __init__(
        self,
        image_size: int = DEFAULT_IMAGE_SIZE,
        embedding_dim: int = DEFAULT_EMBEDDING_DIM,
        seed: int = 42,
    ) -> None:
        super().__init__()
        if image_size % 4 != 0:
            raise ValueError(f"`image_size` harus kelipatan 4, diterima: {image_size}")
        self.image_size = int(image_size)
        self.embedding_dim = int(embedding_dim)
        self.seed = int(seed)
        self.weights_source = "deterministic_fixed_filters"

        self.opp_conv = nn.Conv2d(3, 4, kernel_size=1, bias=False)
        self.opp_conv.weight.data.copy_(torch.from_numpy(_OPPONENT_COLOR_WEIGHT).view(4, 3, 1, 1))

        self.lum_conv = nn.Conv2d(3, 1, kernel_size=1, bias=False)
        self.lum_conv.weight.data.copy_(torch.from_numpy(_LUM_WEIGHT).view(1, 3, 1, 1))

        self.edge_conv = nn.Conv2d(1, 4, kernel_size=3, padding=1, bias=False)
        self.edge_conv.weight.data.copy_(torch.from_numpy(_EDGE_KERNELS).view(4, 1, 3, 3))

        self.lap_conv = nn.Conv2d(1, 1, kernel_size=3, padding=1, bias=False)
        self.lap_conv.weight.data.copy_(torch.from_numpy(_LAP_KERNEL).view(1, 1, 3, 3))

        k4 = self.image_size // 4
        k2 = self.image_size // 2
        self.pool4 = nn.AvgPool2d(kernel_size=k4, stride=k4)
        self.pool2 = nn.AvgPool2d(kernel_size=k2, stride=k2)

        self.proj = nn.Linear(self.FEATURE_DIM, self.embedding_dim, bias=False)
        self.proj.weight.data.copy_(
            torch.from_numpy(_build_orthogonal_projection(self.FEATURE_DIM, self.embedding_dim, seed))
        )

        for p in self.parameters():
            p.requires_grad_(False)
        self.eval()

    def forward(self, pixel_values: torch.Tensor) -> torch.Tensor:
        c = (pixel_values - 0.5) * 2.0

        # 1. Opponent color spatial grid (4 x 4 x 4 = 64 dims)
        opp_feat = self.pool4(self.opp_conv(c)).flatten(1)

        # 2. Quadrant mean & variance statistics (12 + 12 = 24 dims)
        quad_mean = (self.pool2(c) * 0.8).flatten(1)
        quad_var = (self.pool2(c * c - 0.33) * 0.8).flatten(1)

        # 3. Zero-centered directional edge energy (4 x 4 x 4 = 64 dims)
        lum = self.lum_conv(c)
        edge_grid = self.pool4(torch.abs(self.edge_conv(lum)))
        edge_centered = (edge_grid - edge_grid.mean(dim=(2, 3), keepdim=True)) * 2.5
        edge_feat = edge_centered.flatten(1)

        # 4. Zero-centered Laplacian texture energy (1 x 4 x 4 = 16 dims)
        lap_grid = self.pool4(torch.abs(self.lap_conv(lum)))
        lap_centered = (lap_grid - lap_grid.mean(dim=(2, 3), keepdim=True)) * 2.5
        lap_feat = lap_centered.flatten(1)

        feats = torch.cat([opp_feat, quad_mean, quad_var, edge_feat, lap_feat], dim=1)
        proj = self.proj(feats)
        norm = torch.sqrt(torch.sum(proj * proj, dim=1, keepdim=True) + 1e-12)
        return proj / norm


class MobileNetV3SmallEmbedder(nn.Module):
    """Pretrained MobileNetV3-Small visual embedder exported to OpenVINO IR."""

    FEATURE_DIM = MOBILENET_V3_SMALL_FEATURE_DIM  # 576 pooled channels from `features`

    def __init__(
        self,
        image_size: int = DEFAULT_MOBILENET_IMAGE_SIZE,
        embedding_dim: int = DEFAULT_EMBEDDING_DIM,
        pretrained: bool = True,
        seed: int = 42,
        allow_uninitialized_fallback: bool = True,
    ) -> None:
        super().__init__()
        if image_size < 32 or image_size % 32 != 0:
            raise ValueError(
                f"`image_size` MobileNetV3-Small harus kelipatan 32 (>= 32), diterima: {image_size}"
            )
        if embedding_dim <= 0 or embedding_dim > self.FEATURE_DIM:
            raise ValueError(
                f"`embedding_dim` harus di antara 1 dan {self.FEATURE_DIM}, diterima: {embedding_dim}"
            )

        from torchvision.models import MobileNet_V3_Small_Weights, mobilenet_v3_small

        self.image_size = int(image_size)
        self.embedding_dim = int(embedding_dim)
        self.seed = int(seed)
        self.pretrained_requested = bool(pretrained)

        if pretrained:
            try:
                base = mobilenet_v3_small(weights=MobileNet_V3_Small_Weights.DEFAULT)
                self.weights_source = str(MobileNet_V3_Small_Weights.DEFAULT.name)
            except Exception:
                if not allow_uninitialized_fallback:
                    raise
                torch.manual_seed(self.seed)
                base = mobilenet_v3_small(weights=None)
                self.weights_source = "uninitialized_offline_fallback"
        else:
            torch.manual_seed(self.seed)
            base = mobilenet_v3_small(weights=None)
            self.weights_source = "uninitialized_seeded"

        self.features = base.features
        self.avgpool = base.avgpool
        self.register_buffer(
            "img_mean",
            torch.tensor(_IMAGENET_MEAN, dtype=torch.float32).view(1, 3, 1, 1),
        )
        self.register_buffer(
            "img_std",
            torch.tensor(_IMAGENET_STD, dtype=torch.float32).view(1, 3, 1, 1),
        )

        if self.embedding_dim != self.FEATURE_DIM:
            self.proj: nn.Linear | None = nn.Linear(self.FEATURE_DIM, self.embedding_dim, bias=False)
            self.proj.weight.data.copy_(
                torch.from_numpy(_build_orthogonal_projection(self.FEATURE_DIM, self.embedding_dim, self.seed))
            )
        else:
            self.proj = None

        for p in self.parameters():
            p.requires_grad_(False)
        self.eval()

    def forward(self, pixel_values: torch.Tensor) -> torch.Tensor:
        x = (pixel_values - self.img_mean) / self.img_std
        feats = self.avgpool(self.features(x)).flatten(1)
        centered = feats - feats.mean(dim=1, keepdim=True)
        out = self.proj(centered) if self.proj is not None else centered
        norm = torch.clamp(torch.sqrt(torch.sum(out * out, dim=1, keepdim=True) + 1e-24), min=1e-12)
        return out / norm


def build_visual_embedder(
    backbone: str = "lightweight",
    image_size: int | None = None,
    embedding_dim: int = DEFAULT_EMBEDDING_DIM,
    pretrained: bool = True,
    seed: int = 42,
    allow_uninitialized_fallback: bool = True,
) -> nn.Module:
    """Instantiate the requested visual embedding PyTorch module."""
    norm = _normalize_backbone(backbone)
    if norm == "mobilenet_v3_small":
        eff_size = int(image_size) if image_size is not None else DEFAULT_MOBILENET_IMAGE_SIZE
        return MobileNetV3SmallEmbedder(
            image_size=eff_size,
            embedding_dim=embedding_dim,
            pretrained=pretrained,
            seed=seed,
            allow_uninitialized_fallback=allow_uninitialized_fallback,
        )
    eff_size = int(image_size) if image_size is not None else DEFAULT_IMAGE_SIZE
    return LightweightVisualEmbedder(
        image_size=eff_size,
        embedding_dim=embedding_dim,
        seed=seed,
    )


def _conv3x3_same_np(x_b1hw: np.ndarray, kernel_k33: np.ndarray) -> np.ndarray:
    """Zero-padded 3x3 2D convolution across batch and output kernels in pure NumPy."""
    b, _, h, w = x_b1hw.shape
    padded = np.pad(x_b1hw[:, 0], ((0, 0), (1, 1), (1, 1)), mode="constant")
    out = np.zeros((b, kernel_k33.shape[0], h, w), dtype=np.float32)
    for dy in range(3):
        for dx in range(3):
            patch = padded[:, dy : dy + h, dx : dx + w]  # (B, H, W)
            out += np.einsum("bhw,k->bkhw", patch, kernel_k33[:, dy, dx])
    return out


def numpy_embed_batch(
    pixel_values: np.ndarray,
    embedding_dim: int = DEFAULT_EMBEDDING_DIM,
    seed: int = 42,
) -> np.ndarray:
    """Pure-NumPy lightweight fallback matching `LightweightVisualEmbedder` math."""
    x = np.asarray(pixel_values, dtype=np.float32)
    b, _, h, w = x.shape
    c = (x - 0.5) * 2.0

    k4h, k4w = h // 4, w // 4
    k2h, k2w = h // 2, w // 2

    opp = np.einsum("bchw,kc->bkhw", c, _OPPONENT_COLOR_WEIGHT)
    opp_feat = opp.reshape(b, 4, 4, k4h, 4, k4w).mean(axis=(3, 5)).reshape(b, -1)

    quad_mean = (c.reshape(b, 3, 2, k2h, 2, k2w).mean(axis=(3, 5)) * 0.8).reshape(b, -1)
    quad_var = ((c * c - 0.33).reshape(b, 3, 2, k2h, 2, k2w).mean(axis=(3, 5)) * 0.8).reshape(b, -1)

    lum = np.einsum("bchw,c->bhw", c, _LUM_WEIGHT)[:, None, :, :]
    edges = np.abs(_conv3x3_same_np(lum, _EDGE_KERNELS))
    edge_grid = edges.reshape(b, 4, 4, k4h, 4, k4w).mean(axis=(3, 5))
    edge_centered = (edge_grid - edge_grid.mean(axis=(2, 3), keepdims=True)) * 2.5
    edge_feat = edge_centered.reshape(b, -1)

    lap = np.abs(_conv3x3_same_np(lum, _LAP_KERNEL[None, :, :]))
    lap_grid = lap.reshape(b, 1, 4, k4h, 4, k4w).mean(axis=(3, 5))
    lap_centered = (lap_grid - lap_grid.mean(axis=(2, 3), keepdims=True)) * 2.5
    lap_feat = lap_centered.reshape(b, -1)

    feats = np.concatenate([opp_feat, quad_mean, quad_var, edge_feat, lap_feat], axis=1)
    proj_w = _build_orthogonal_projection(LightweightVisualEmbedder.FEATURE_DIM, embedding_dim, seed)
    proj = feats @ proj_w.T
    norms = np.sqrt(np.sum(proj * proj, axis=1, keepdims=True) + 1e-12)
    return (proj / norms).astype(np.float32)


def preprocess_image(
    image_or_path: str | Path | Image.Image,
    size: int = DEFAULT_IMAGE_SIZE,
) -> np.ndarray:
    """Load an image/path and return `(1, 3, size, size)` float32 tensor in `[0, 1]`."""
    if isinstance(image_or_path, Image.Image):
        img = image_or_path.convert("RGB")
    else:
        with Image.open(Path(image_or_path)) as handle:
            img = handle.convert("RGB")
    resized = img.resize((int(size), int(size)), Image.Resampling.BILINEAR)
    arr = np.asarray(resized, dtype=np.float32) / 255.0
    nchw = np.transpose(arr, (2, 0, 1))[None, ...]
    return np.ascontiguousarray(nchw, dtype=np.float32)


def _render_synthetic_webpage_card(size: int, idx: int) -> np.ndarray:
    """Generate deterministic structured webpage-like RGB image for INT8 calibration/probing."""
    palettes = [
        ((24, 12, 46), (226, 178, 36), (112, 42, 168), (248, 240, 210)),
        ((44, 12, 16), (218, 42, 42), (242, 198, 52), (255, 244, 244)),
        ((244, 247, 250), (26, 62, 108), (210, 224, 238), (34, 48, 66)),
        ((238, 248, 244), (16, 118, 92), (186, 226, 212), (20, 62, 52)),
        ((18, 28, 44), (240, 140, 32), (38, 72, 116), (235, 242, 248)),
        ((250, 246, 238), (156, 74, 24), (226, 208, 184), (48, 36, 26)),
    ]
    bg, accent, secondary, text_c = palettes[idx % len(palettes)]
    img = Image.new("RGB", (size, size), bg)
    draw = ImageDraw.Draw(img)

    # Top header bar
    header_h = max(14, size // 7)
    draw.rectangle([0, 0, size, header_h], fill=secondary)
    draw.rectangle([8, 4, size // 3, header_h - 4], fill=accent)

    # Hero banner with slight variant offset
    offset = (idx * 5) % max(8, size // 12)
    hero_top = header_h + 6 + (offset // 3)
    hero_bot = min(size - 24, hero_top + size // 3)
    draw.rectangle([10, hero_top, size - 10, hero_bot], fill=accent, outline=text_c, width=2)
    draw.rectangle([20, hero_top + 8, size - 24 - offset, hero_top + 18], fill=bg)

    # Grid of 3 UI cards underneath
    card_top = hero_bot + 8
    card_bot = size - 10
    if card_bot > card_top + 8:
        cols = 3
        gap = 6
        card_w = (size - 20 - gap * (cols - 1)) // cols
        for c in range(cols):
            x0 = 10 + c * (card_w + gap)
            x1 = x0 + card_w
            fill_c = secondary if (c + idx) % 2 == 0 else text_c
            draw.rectangle([x0, card_top, x1, card_bot], fill=fill_c, outline=accent, width=1)

    return preprocess_image(img, size=size)


def _build_calibration_tensors(
    image_size: int,
    calibration_dir: str | Path | None = None,
    n_samples: int = 24,
) -> list[np.ndarray]:
    """Collect realistic webpage screenshot tensors (plus mild augmentations) for NNCF INT8."""
    base_real: list[np.ndarray] = []
    target_n = max(4, int(n_samples))

    if calibration_dir is not None:
        cdir = Path(calibration_dir)
        if cdir.is_dir():
            for png in sorted(cdir.glob("*.png")):
                if len(base_real) >= target_n:
                    break
                try:
                    base_real.append(preprocess_image(png, size=image_size))
                except Exception:
                    continue

    samples: list[np.ndarray] = list(base_real)
    # Mild deterministic photometric & flip augmentations preserve real UI activation statistics.
    if base_real and len(samples) < target_n:
        aug_fns = (
            lambda x: np.clip(x * 0.92 + 0.04, 0.0, 1.0).astype(np.float32),
            lambda x: np.clip(x * 1.08 - 0.04, 0.0, 1.0).astype(np.float32),
            lambda x: np.ascontiguousarray(x[:, :, :, ::-1], dtype=np.float32),
        )
        for aug in aug_fns:
            for img in base_real:
                if len(samples) >= target_n:
                    break
                samples.append(aug(img))
            if len(samples) >= target_n:
                break

    idx = 0
    while len(samples) < target_n:
        samples.append(_render_synthetic_webpage_card(image_size, idx))
        idx += 1

    return samples[:target_n]


def cosine_similarity(vec_a: np.ndarray, vec_b: np.ndarray) -> float:
    """Compute bounded cosine similarity `[-1.0, 1.0]` between two 1D vectors."""
    a = np.asarray(vec_a, dtype=np.float64).reshape(-1)
    b = np.asarray(vec_b, dtype=np.float64).reshape(-1)
    denom = float(np.linalg.norm(a) * np.linalg.norm(b))
    if denom <= 1e-12:
        return 0.0
    sim = float(np.dot(a, b) / denom)
    return max(-1.0, min(1.0, sim))


def pairwise_similarity_matrix(embeddings: np.ndarray) -> np.ndarray:
    """Compute `(N, N)` symmetric cosine similarity matrix with unit diagonal."""
    mat = np.asarray(embeddings, dtype=np.float64)
    if mat.ndim == 1:
        mat = mat[None, :]
    norms = np.linalg.norm(mat, axis=1, keepdims=True)
    norms = np.maximum(norms, 1e-12)
    unit = mat / norms
    sim = np.clip(unit @ unit.T, -1.0, 1.0)
    np.fill_diagonal(sim, 1.0)
    return sim


def export_visual_embedder(
    onnx_path: str | Path = "models/onnx/visual_embedder.onnx",
    ov_dir: str | Path = "models/openvino/visual",
    image_size: int | None = None,
    embedding_dim: int = DEFAULT_EMBEDDING_DIM,
    opset_version: int = 18,
    device: str = "CPU",
    seed: int = 42,
    backbone: str = "lightweight",
    pretrained: bool = True,
    enable_int8: bool = False,
    calibration_dir: str | Path | None = None,
    int8_calibration_samples: int = 24,
) -> dict[str, Any]:
    """Export visual embedder (`lightweight` or `mobilenet_v3_small`) to ONNX & OpenVINO IR."""
    import onnx

    norm_backbone = _normalize_backbone(backbone)
    eff_image_size = (
        int(image_size)
        if image_size is not None
        else (DEFAULT_MOBILENET_IMAGE_SIZE if norm_backbone == "mobilenet_v3_small" else DEFAULT_IMAGE_SIZE)
    )

    onnx_file = Path(onnx_path)
    ov_root = Path(ov_dir)
    onnx_file.parent.mkdir(parents=True, exist_ok=True)
    data_sidecar = Path(f"{onnx_file}.data")
    if data_sidecar.exists():
        data_sidecar.unlink()

    model = build_visual_embedder(
        backbone=norm_backbone,
        image_size=eff_image_size,
        embedding_dim=embedding_dim,
        pretrained=pretrained,
        seed=seed,
    )
    dummy = torch.rand((2, 3, eff_image_size, eff_image_size), dtype=torch.float32)

    try:
        batch_dim = torch.export.Dim("batch_size", min=1)
        torch.onnx.export(
            model,
            (dummy,),
            str(onnx_file),
            input_names=["pixel_values"],
            output_names=["embedding"],
            dynamic_shapes={"pixel_values": {0: batch_dim}},
            opset_version=max(int(opset_version), 18),
            dynamo=True,
            external_data=False,
        )
    except Exception:
        torch.onnx.export(
            model,
            (dummy,),
            str(onnx_file),
            input_names=["pixel_values"],
            output_names=["embedding"],
            dynamic_axes={"pixel_values": {0: "batch_size"}, "embedding": {0: "batch_size"}},
            opset_version=int(opset_version),
            do_constant_folding=True,
            dynamo=False,
        )

    if data_sidecar.exists():
        data_sidecar.unlink()

    onnx_proto = onnx.load(str(onnx_file))
    onnx.checker.check_model(onnx_proto)

    ov = ensure_openvino()
    core = ov.Core()
    ov_model = ov.convert_model(str(onnx_file))

    if norm_backbone == "mobilenet_v3_small":
        probe_tensors = _build_calibration_tensors(
            eff_image_size,
            calibration_dir=calibration_dir,
            n_samples=6,
        )
        x_probe = np.concatenate(probe_tensors[:6], axis=0)
    else:
        rng = np.random.default_rng(123)
        x_probe = rng.random((4, 3, eff_image_size, eff_image_size), dtype=np.float32)

    with torch.no_grad():
        pt_probe = model(torch.from_numpy(x_probe)).cpu().numpy()

    artifacts: dict[str, Any] = {
        "onnx": {
            "path": onnx_file.as_posix(),
            "size_kb": round(onnx_file.stat().st_size / 1024.0, 2),
        }
    }

    for prec, compress_fp16 in (("fp32", False), ("fp16", True)):
        prec_dir = ov_root / prec
        prec_dir.mkdir(parents=True, exist_ok=True)
        xml_path = prec_dir / "visual_embedder.xml"
        bin_path = prec_dir / "visual_embedder.bin"
        ov.save_model(ov_model, str(xml_path), compress_to_fp16=compress_fp16)

        compiled = core.compile_model(str(xml_path), device)
        ov_out = np.asarray(compiled(x_probe)[0], dtype=np.float32)
        abs_diff = np.abs(pt_probe - ov_out)
        cos_parities = [cosine_similarity(pt_probe[i], ov_out[i]) for i in range(len(x_probe))]

        artifacts[prec] = {
            "xml_path": xml_path.as_posix(),
            "bin_path": bin_path.as_posix(),
            "total_size_kb": round((xml_path.stat().st_size + bin_path.stat().st_size) / 1024.0, 2),
            "max_abs_diff": round(float(np.max(abs_diff)), 6),
            "mean_abs_diff": round(float(np.mean(abs_diff)), 6),
            "min_cosine_parity": round(float(min(cos_parities)), 6),
        }

    int8_status = "disabled"
    if enable_int8:
        has_nncf = importlib.util.find_spec("nncf") is not None
        if not has_nncf:
            int8_status = "skipped_missing_nncf"
        else:
            import nncf

            calib_tensors = _build_calibration_tensors(
                eff_image_size,
                calibration_dir=calibration_dir,
                n_samples=int8_calibration_samples,
            )
            input_name = ov_model.inputs[0].get_any_name()
            calib_dataset = nncf.Dataset(calib_tensors, lambda batch: {input_name: batch})
            scope_cls = getattr(nncf, "Scope", None) or nncf.IgnoredScope
            ignored_types = [
                "MatMul",
                "Multiply",
                "Sqrt",
                "Divide",
                "ReduceMean",
                "ReduceSum",
                "HardSigmoid",
            ]
            ov_int8_model = nncf.quantize(
                ov_model,
                calib_dataset,
                preset=nncf.QuantizationPreset.MIXED,
                subset_size=len(calib_tensors),
                ignored_scope=scope_cls(types=ignored_types),
            )

            int8_dir = ov_root / "int8"
            int8_dir.mkdir(parents=True, exist_ok=True)
            int8_xml = int8_dir / "visual_embedder.xml"
            int8_bin = int8_dir / "visual_embedder.bin"
            ov.save_model(ov_int8_model, str(int8_xml), compress_to_fp16=False)

            compiled_int8 = core.compile_model(str(int8_xml), device)
            ov_int8_out = np.asarray(compiled_int8(x_probe)[0], dtype=np.float32)
            abs_diff_8 = np.abs(pt_probe - ov_int8_out)
            cos_parities_8 = [cosine_similarity(pt_probe[i], ov_int8_out[i]) for i in range(len(x_probe))]

            artifacts["int8"] = {
                "xml_path": int8_xml.as_posix(),
                "bin_path": int8_bin.as_posix(),
                "total_size_kb": round((int8_xml.stat().st_size + int8_bin.stat().st_size) / 1024.0, 2),
                "max_abs_diff": round(float(np.max(abs_diff_8)), 6),
                "mean_abs_diff": round(float(np.mean(abs_diff_8)), 6),
                "min_cosine_parity": round(float(min(cos_parities_8)), 6),
                "calibration_samples": len(calib_tensors),
            }
            int8_status = "exported"

    meta = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "backbone": norm_backbone,
        "architecture": type(model).__name__,
        "weights_source": getattr(model, "weights_source", "unknown"),
        "param_count": int(sum(p.numel() for p in model.parameters())),
        "image_size": int(eff_image_size),
        "embedding_dim": int(embedding_dim),
        "seed": int(seed),
        "device": device,
        "int8_status": int8_status,
        "artifacts": artifacts,
    }
    ov_root.mkdir(parents=True, exist_ok=True)
    (ov_root / "metadata.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    return meta


class VisualEmbeddingClient:
    """Thread-safe OpenVINO IR visual embedding client with deterministic offline fallback."""

    def __init__(
        self,
        ov_dir: str | Path = "models/openvino/visual",
        precision: str = "fp16",
        image_size: int | None = None,
        embedding_dim: int = DEFAULT_EMBEDDING_DIM,
        device: str = "CPU",
        force_fallback: bool = False,
        seed: int = 42,
        backbone: str = "lightweight",
        fallback_ov_dir: str | Path | None = None,
    ) -> None:
        self.ov_dir = Path(ov_dir)
        self.fallback_ov_dir = Path(fallback_ov_dir) if fallback_ov_dir is not None else None
        self.requested_backbone = _normalize_backbone(backbone)
        self.backbone = self.requested_backbone
        self.requested_precision = str(precision).lower()
        self.image_size = (
            int(image_size)
            if image_size is not None
            else (
                DEFAULT_MOBILENET_IMAGE_SIZE
                if self.requested_backbone == "mobilenet_v3_small"
                else DEFAULT_IMAGE_SIZE
            )
        )
        self.embedding_dim = int(embedding_dim)
        self.device = str(device)
        self.seed = int(seed)
        self._tls = threading.local()

        self._compiled_model = None
        self._input_name = "pixel_values"
        self._output_port = None
        self.backend = "numpy_fallback"
        self.xml_path: str | None = None
        self.fallback_used = bool(force_fallback)

        def _try_compile(xml_candidate: Path, active_backbone: str, active_precision: str) -> bool:
            if not xml_candidate.exists():
                return False
            try:
                ov = ensure_openvino()
                core = ov.Core()
                compiled = core.compile_model(
                    str(xml_candidate),
                    self.device,
                    {"PERFORMANCE_HINT": "LATENCY"},
                )
                self._compiled_model = compiled
                self._input_name = compiled.inputs[0].get_any_name()
                self._output_port = compiled.outputs[0]
                self.backbone = active_backbone
                if active_backbone == "lightweight":
                    self.backend = f"openvino_visual_{active_precision}"
                else:
                    self.backend = f"openvino_visual_{active_backbone}_{active_precision}"
                self.xml_path = xml_candidate.as_posix()
                return True
            except Exception:
                self._compiled_model = None
                return False

        if not force_fallback and self.requested_precision in SUPPORTED_PRECISIONS:
            primary_xml = self.ov_dir / self.requested_precision / "visual_embedder.xml"
            loaded = _try_compile(primary_xml, self.requested_backbone, self.requested_precision)
            if not loaded and self.fallback_ov_dir is not None and self.requested_backbone != "lightweight":
                for fb_prec in ("fp16", "fp32"):
                    fb_xml = self.fallback_ov_dir / fb_prec / "visual_embedder.xml"
                    if _try_compile(fb_xml, "lightweight", fb_prec):
                        self.image_size = DEFAULT_IMAGE_SIZE
                        self.fallback_used = True
                        loaded = True
                        break
            if not loaded:
                self.backbone = "lightweight"
                self.backend = "numpy_fallback"
                self.fallback_used = True
        else:
            self.backbone = "lightweight"
            self.backend = "numpy_fallback"
            self.fallback_used = True

    @classmethod
    def from_config(
        cls,
        config_path: str | Path = DEFAULT_CONFIG_PATH,
        precision: str | None = None,
        force_fallback: bool = False,
        backbone: str | None = None,
    ) -> "VisualEmbeddingClient":
        cfg_file = Path(config_path)
        cfg = load_settings(cfg_file)
        paths = cfg.get("paths", {})
        ov_cfg = cfg.get("openvino", {})
        radar_cfg = cfg.get("radar_sandbox", {})

        # Resolve relative model directories against project root when config lives under `config/`.
        base_root = cfg_file.resolve().parent.parent if cfg_file.parent.name == "config" else Path(".")

        def _resolve_dir(rel_or_abs: str) -> Path:
            p = Path(rel_or_abs)
            if p.is_absolute() or p.exists():
                return p
            candidate = base_root / p
            return candidate if candidate.exists() else p

        selected_backbone = _normalize_backbone(
            backbone or str(radar_cfg.get("visual_backbone", "lightweight"))
        )
        lightweight_dir = _resolve_dir(str(paths.get("visual_embedding_dir", "models/openvino/visual")))

        if selected_backbone == "mobilenet_v3_small":
            mobilenet_dir = _resolve_dir(
                str(paths.get("visual_mobilenet_dir", "models/openvino/visual_mobilenet_v3_small"))
            )
            return cls(
                ov_dir=mobilenet_dir,
                precision=precision or str(radar_cfg.get("visual_mobilenet_default_precision", "fp16")),
                image_size=int(radar_cfg.get("visual_mobilenet_image_size", DEFAULT_MOBILENET_IMAGE_SIZE)),
                embedding_dim=int(radar_cfg.get("visual_mobilenet_embedding_dim", DEFAULT_EMBEDDING_DIM)),
                device=str(ov_cfg.get("device", "CPU")),
                force_fallback=force_fallback,
                backbone="mobilenet_v3_small",
                fallback_ov_dir=lightweight_dir,
            )

        return cls(
            ov_dir=lightweight_dir,
            precision=precision or str(radar_cfg.get("visual_default_precision", "fp16")),
            image_size=int(radar_cfg.get("visual_image_size", DEFAULT_IMAGE_SIZE)),
            embedding_dim=int(radar_cfg.get("visual_embedding_dim", DEFAULT_EMBEDDING_DIM)),
            device=str(ov_cfg.get("device", "CPU")),
            force_fallback=force_fallback,
            backbone="lightweight",
        )

    def embed_array(self, batch_nchw: np.ndarray) -> tuple[np.ndarray, float]:
        """Compute L2-normalized `(B, D)` visual embeddings from a float32 NCHW tensor."""
        arr = np.ascontiguousarray(batch_nchw, dtype=np.float32)
        t0 = time.perf_counter_ns()
        if self._compiled_model is not None:
            infer_req = getattr(self._tls, "infer_req", None)
            if infer_req is None:
                infer_req = self._compiled_model.create_infer_request()
                self._tls.infer_req = infer_req
            infer_req.infer({self._input_name: arr})
            emb = np.asarray(infer_req.get_tensor(self._output_port).data, dtype=np.float32).copy()
        else:
            emb = numpy_embed_batch(arr, embedding_dim=self.embedding_dim, seed=self.seed)
        elapsed_ms = (time.perf_counter_ns() - t0) / 1e6
        return emb, round(elapsed_ms, 4)

    def embed_image(self, image_or_path: str | Path | Image.Image) -> tuple[np.ndarray, float]:
        arr = preprocess_image(image_or_path, size=self.image_size)
        emb, ms = self.embed_array(arr)
        return emb[0], ms

    def embed_batch(self, images_or_paths: list[str | Path | Image.Image]) -> tuple[np.ndarray, float]:
        if not images_or_paths:
            return np.zeros((0, self.embedding_dim), dtype=np.float32), 0.0
        stack = np.concatenate(
            [preprocess_image(item, size=self.image_size) for item in images_or_paths],
            axis=0,
        )
        return self.embed_array(stack)


def find_polymorphic_clusters(
    records: list[dict[str, Any]],
    sim_matrix: np.ndarray,
    threshold: float = DEFAULT_SIM_THRESHOLD,
) -> dict[str, Any]:
    """Identify polymorphic clones (distinct `html_sha256`, high cosine sim) & visual clusters."""
    n = len(records)
    if n == 0:
        return {
            "threshold": float(threshold),
            "high_similarity_pairs": [],
            "polymorphic_pairs": [],
            "visual_clusters": [],
            "polymorphic_domain_count": 0,
            "stealth_matched_count": 0,
        }

    eff_thr = float(threshold)
    high_pairs: list[dict[str, Any]] = []
    poly_pairs: list[dict[str, Any]] = []
    adjacency: dict[int, set[int]] = {i: set() for i in range(n)}

    for i in range(n):
        for j in range(i + 1, n):
            sim = round(float(sim_matrix[i, j]), 6)
            if sim < eff_thr:
                continue
            ri = records[i]
            rj = records[j]
            sha_i = str(ri.get("html_sha256") or "")
            sha_j = str(rj.get("html_sha256") or "")
            is_poly = bool(sha_i and sha_j and sha_i != sha_j)
            involves_stealth = bool(ri.get("is_stealth_domain") or rj.get("is_stealth_domain"))

            pair_info = {
                "domain_a": str(ri.get("domain") or ""),
                "domain_b": str(rj.get("domain") or ""),
                "cosine_similarity": sim,
                "html_sha256_a": sha_i,
                "html_sha256_b": sha_j,
                "different_html_hash": is_poly,
                "involves_stealth": involves_stealth,
                "template_group_a": ri.get("template_group", ""),
                "template_group_b": rj.get("template_group", ""),
            }
            high_pairs.append(pair_info)
            if is_poly:
                poly_pairs.append(pair_info)
            adjacency[i].add(j)
            adjacency[j].add(i)

    visited: set[int] = set()
    clusters: list[dict[str, Any]] = []
    clu_idx = 0
    for start in range(n):
        if start in visited or not adjacency[start]:
            continue
        stack = [start]
        comp: list[int] = []
        while stack:
            cur = stack.pop()
            if cur in visited:
                continue
            visited.add(cur)
            comp.append(cur)
            stack.extend(adjacency[cur] - visited)
        if len(comp) < 2:
            continue

        comp.sort()
        clu_idx += 1
        pair_sims = [
            float(sim_matrix[comp[a], comp[b]])
            for a in range(len(comp))
            for b in range(a + 1, len(comp))
        ]
        members = [str(records[k].get("domain") or "") for k in comp]
        unique_hashes = {str(records[k].get("html_sha256") or "") for k in comp if records[k].get("html_sha256")}
        stealth_members = [str(records[k].get("domain") or "") for k in comp if records[k].get("is_stealth_domain")]
        clusters.append(
            {
                "cluster_id": f"VIS-CLU-{clu_idx:04d}",
                "member_count": len(comp),
                "members": members,
                "unique_html_hashes": len(unique_hashes),
                "is_polymorphic_cluster": len(unique_hashes) >= 2,
                "stealth_members": stealth_members,
                "mean_cosine_similarity": round(float(np.mean(pair_sims)), 4),
                "min_cosine_similarity": round(float(np.min(pair_sims)), 4),
                "max_cosine_similarity": round(float(np.max(pair_sims)), 4),
            }
        )

    poly_pairs.sort(key=lambda p: (-p["cosine_similarity"], p["domain_a"]))
    high_pairs.sort(key=lambda p: (-p["cosine_similarity"], p["domain_a"]))
    poly_domains = {p["domain_a"] for p in poly_pairs} | {p["domain_b"] for p in poly_pairs}
    domain_index = {str(r.get("domain")): r for r in records}
    stealth_matched = {
        dom
        for p in poly_pairs
        for dom in (p["domain_a"], p["domain_b"])
        if domain_index.get(dom, {}).get("is_stealth_domain")
    }

    return {
        "threshold": eff_thr,
        "high_similarity_pairs": high_pairs,
        "polymorphic_pairs": poly_pairs,
        "visual_clusters": clusters,
        "polymorphic_domain_count": len(poly_domains),
        "stealth_matched_count": len(stealth_matched),
    }


def benchmark_visual_cpu(
    ov_dir: str | Path = "models/openvino/visual",
    image_size: int | None = None,
    embedding_dim: int = DEFAULT_EMBEDDING_DIM,
    warmup: int = 20,
    runs: int = 120,
    backbone: str = "lightweight",
    pretrained: bool = True,
) -> dict[str, Any]:
    """Benchmark PyTorch CPU vs OpenVINO FP32/FP16/INT8 vs NumPy fallback single-image latency."""
    norm_backbone = _normalize_backbone(backbone)
    eff_size = (
        int(image_size)
        if image_size is not None
        else (DEFAULT_MOBILENET_IMAGE_SIZE if norm_backbone == "mobilenet_v3_small" else DEFAULT_IMAGE_SIZE)
    )
    x_one = np.random.default_rng(7).random((1, 3, eff_size, eff_size), dtype=np.float32)
    pt_model = build_visual_embedder(
        backbone=norm_backbone,
        image_size=eff_size,
        embedding_dim=embedding_dim,
        pretrained=pretrained,
    )
    pt_size_kb = (sum(p.numel() * p.element_size() for p in pt_model.parameters())) / 1024.0
    x_torch = torch.from_numpy(x_one)

    results: list[dict[str, Any]] = []

    def _time_loop(fn: Any, label: str, size_kb: float) -> dict[str, Any]:
        for _ in range(warmup):
            fn()
        lat_ms: list[float] = []
        t_start = time.perf_counter_ns()
        for _ in range(runs):
            t0 = time.perf_counter_ns()
            fn()
            lat_ms.append((time.perf_counter_ns() - t0) / 1e6)
        total_sec = max(1e-9, (time.perf_counter_ns() - t_start) / 1e9)
        return {
            "backend": label,
            "mean_latency_ms": round(float(np.mean(lat_ms)), 4),
            "p95_latency_ms": round(float(np.percentile(lat_ms, 95)), 4),
            "throughput_img_s": round(runs / total_sec, 1),
            "artifact_size_kb": round(float(size_kb), 2),
        }

    with torch.no_grad():
        results.append(_time_loop(lambda: pt_model(x_torch), "pytorch_cpu", pt_size_kb))

    ov_root = Path(ov_dir)
    for prec in ("fp32", "fp16", "int8"):
        xml = ov_root / prec / "visual_embedder.xml"
        bin_p = ov_root / prec / "visual_embedder.bin"
        if xml.exists():
            client = VisualEmbeddingClient(
                ov_dir=ov_root,
                precision=prec,
                image_size=eff_size,
                embedding_dim=embedding_dim,
                backbone=norm_backbone,
            )
            size_kb = (xml.stat().st_size + (bin_p.stat().st_size if bin_p.exists() else 0)) / 1024.0
            results.append(_time_loop(lambda c=client: c.embed_array(x_one), f"openvino_{prec}", size_kb))

    fb_client = VisualEmbeddingClient(
        ov_dir=ov_root,
        force_fallback=True,
        image_size=eff_size,
        embedding_dim=embedding_dim,
        backbone="lightweight",
    )
    results.append(_time_loop(lambda: fb_client.embed_array(x_one), "numpy_fallback", 0.0))

    pt_mean = next((r["mean_latency_ms"] for r in results if r["backend"] == "pytorch_cpu"), 1.0)
    for row in results:
        row["speedup_vs_pytorch"] = round(pt_mean / max(1e-6, row["mean_latency_ms"]), 2)

    return {
        "backbone": norm_backbone,
        "image_size": eff_size,
        "warmup_runs": warmup,
        "measured_runs": runs,
        "results": results,
    }


def analyze_sandbox_reports(
    sandbox_json: str | Path = "data/processed/radar_sandbox/sandbox_reports.json",
    output_json: str | Path = "data/processed/radar_sandbox/visual_similarity_summary.json",
    ov_dir: str | Path = "models/openvino/visual",
    precision: str = "fp16",
    threshold: float = DEFAULT_SIM_THRESHOLD,
    image_size: int | None = None,
    embedding_dim: int = DEFAULT_EMBEDDING_DIM,
    run_benchmark: bool = True,
    backbone: str = "lightweight",
    fallback_ov_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Embed sandbox screenshots via OpenVINO IR and detect polymorphic/stealth clones."""
    norm_backbone = _normalize_backbone(backbone)
    eff_size = (
        int(image_size)
        if image_size is not None
        else (DEFAULT_MOBILENET_IMAGE_SIZE if norm_backbone == "mobilenet_v3_small" else DEFAULT_IMAGE_SIZE)
    )

    sb_path = Path(sandbox_json)
    if not sb_path.exists():
        raise FileNotFoundError(f"Laporan sandbox tidak ditemukan: {sb_path}")
    sb_data = json.loads(sb_path.read_text(encoding="utf-8"))
    reports = sb_data.get("reports") or []

    client = VisualEmbeddingClient(
        ov_dir=ov_dir,
        precision=precision,
        image_size=eff_size,
        embedding_dim=embedding_dim,
        backbone=norm_backbone,
        fallback_ov_dir=fallback_ov_dir,
    )

    valid_records: list[dict[str, Any]] = []
    shot_paths: list[Path] = []
    for rep in reports:
        shot = rep.get("screenshot_path")
        if shot and Path(shot).exists():
            valid_records.append(rep)
            shot_paths.append(Path(shot))

    per_img_ms: list[float] = []
    embs: list[np.ndarray] = []
    for sp in shot_paths:
        vec, ms = client.embed_image(sp)
        embs.append(vec)
        per_img_ms.append(ms)

    emb_mat = np.stack(embs, axis=0) if embs else np.zeros((0, embedding_dim), dtype=np.float32)
    sim_mat = pairwise_similarity_matrix(emb_mat) if len(embs) > 0 else np.zeros((0, 0), dtype=np.float64)
    poly_summary = find_polymorphic_clusters(valid_records, sim_mat, threshold=threshold)

    # Separation stats between known same-template gambling pairs vs gambling-vs-benign pairs
    same_tpl_sims: list[float] = []
    cross_benign_sims: list[float] = []
    for i in range(len(valid_records)):
        for j in range(i + 1, len(valid_records)):
            gi = str(valid_records[i].get("template_group") or "")
            gj = str(valid_records[j].get("template_group") or "")
            s_val = float(sim_mat[i, j])
            if gi and gi == gj:
                same_tpl_sims.append(s_val)
            elif (gi.startswith("benign") and not gj.startswith("benign")) or (
                gj.startswith("benign") and not gi.startswith("benign")
            ):
                cross_benign_sims.append(s_val)

    bench = (
        benchmark_visual_cpu(
            ov_dir=ov_dir,
            image_size=eff_size,
            embedding_dim=embedding_dim,
            warmup=10 if norm_backbone == "mobilenet_v3_small" else 20,
            runs=40 if norm_backbone == "mobilenet_v3_small" else 120,
            backbone=norm_backbone,
        )
        if run_benchmark
        else None
    )

    items_meta = [
        {
            "domain": str(r.get("domain") or ""),
            "html_sha256": str(r.get("html_sha256") or ""),
            "template_group": str(r.get("template_group") or ""),
            "is_stealth_domain": bool(r.get("is_stealth_domain", False)),
            "is_suspicious_content": bool(r.get("is_suspicious_content", False)),
            "lexical_risk_score": float(r.get("lexical_risk_score", 0.0)),
            "stealth_score": float(r.get("stealth_score", 0.0)),
            "screenshot_path": str(r.get("screenshot_path") or ""),
            "inference_ms": per_img_ms[idx],
        }
        for idx, r in enumerate(valid_records)
    ]

    summary: dict[str, Any] = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "backbone": client.backbone,
        "fallback_used": client.fallback_used,
        "backend": client.backend,
        "xml_path": client.xml_path,
        "image_size": client.image_size,
        "embedding_dim": embedding_dim,
        "threshold": float(threshold),
        "stats": {
            "screenshots_embedded": len(valid_records),
            "mean_inference_ms": round(float(np.mean(per_img_ms)), 4) if per_img_ms else 0.0,
            "polymorphic_pairs_detected": len(poly_summary["polymorphic_pairs"]),
            "visual_clusters_detected": len(poly_summary["visual_clusters"]),
            "polymorphic_domains_covered": poly_summary["polymorphic_domain_count"],
            "stealth_domains_matched": poly_summary["stealth_matched_count"],
            "mean_same_template_cosine": round(float(np.mean(same_tpl_sims)), 4) if same_tpl_sims else None,
            "min_same_template_cosine": round(float(np.min(same_tpl_sims)), 4) if same_tpl_sims else None,
            "mean_judol_vs_benign_cosine": round(float(np.mean(cross_benign_sims)), 4) if cross_benign_sims else None,
            "max_judol_vs_benign_cosine": round(float(np.max(cross_benign_sims)), 4) if cross_benign_sims else None,
        },
        "domains": [item["domain"] for item in items_meta],
        "items": items_meta,
        "similarity_matrix": [[round(float(v), 6) for v in row] for row in sim_mat.tolist()],
        "polymorphic_pairs": poly_summary["polymorphic_pairs"],
        "visual_clusters": poly_summary["visual_clusters"],
        "benchmark": bench,
    }

    out_file = Path(output_json)
    out_file.parent.mkdir(parents=True, exist_ok=True)
    out_file.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="PALANG.IN Visual Embedding OpenVINO (Fase 4 / D2)")
    parser.add_argument("--export", action="store_true", help="Ekspor Visual Embedder ke ONNX & OpenVINO IR.")
    parser.add_argument("--analyze-sandbox", action="store_true", help="Analisis screenshot sandbox & cari klaster polimorfik.")
    parser.add_argument("--backbone", choices=SUPPORTED_BACKBONES, default=None)
    parser.add_argument("--precision", choices=("fp16", "fp32", "int8", "numpy_fallback"), default=None)
    parser.add_argument("--enable-int8", action="store_true", help="Aktifkan kuantisasi NNCF INT8 saat ekspor.")
    parser.add_argument("--skip-int8", action="store_true", help="Lewati kuantisasi NNCF INT8 saat ekspor.")
    parser.add_argument("--no-pretrained", action="store_true", help="Jangan muat bobot pretrained ImageNet.")
    parser.add_argument("--threshold", type=float, default=None)
    parser.add_argument("--no-benchmark", action="store_true")
    parser.add_argument("--config", type=str, default=str(DEFAULT_CONFIG_PATH))
    args = parser.parse_args()

    cfg = load_settings(Path(args.config))
    paths = cfg.get("paths", {})
    ov_cfg = cfg.get("openvino", {})
    radar_cfg = cfg.get("radar_sandbox", {})

    backbone = _normalize_backbone(args.backbone or str(radar_cfg.get("visual_backbone", "lightweight")))
    if backbone == "mobilenet_v3_small":
        image_size = int(radar_cfg.get("visual_mobilenet_image_size", DEFAULT_MOBILENET_IMAGE_SIZE))
        emb_dim = int(radar_cfg.get("visual_mobilenet_embedding_dim", DEFAULT_EMBEDDING_DIM))
        ov_dir = Path(paths.get("visual_mobilenet_dir", "models/openvino/visual_mobilenet_v3_small"))
        onnx_path = Path(paths.get("onnx_dir", "models/onnx")) / "visual_embedder_mobilenet_v3_small.onnx"
        output_json = paths.get(
            "visual_mobilenet_similarity_json",
            "data/processed/radar_sandbox/visual_similarity_mobilenet_summary.json",
        )
        precision = args.precision or str(radar_cfg.get("visual_mobilenet_default_precision", "fp16"))
        default_int8 = bool(radar_cfg.get("visual_mobilenet_enable_int8", True))
        int8_samples = int(radar_cfg.get("visual_mobilenet_int8_calibration_samples", 24))
    else:
        image_size = int(radar_cfg.get("visual_image_size", DEFAULT_IMAGE_SIZE))
        emb_dim = int(radar_cfg.get("visual_embedding_dim", DEFAULT_EMBEDDING_DIM))
        ov_dir = Path(paths.get("visual_embedding_dir", "models/openvino/visual"))
        onnx_path = Path(paths.get("onnx_dir", "models/onnx")) / "visual_embedder.onnx"
        output_json = paths.get(
            "visual_similarity_json",
            "data/processed/radar_sandbox/visual_similarity_summary.json",
        )
        precision = args.precision or str(radar_cfg.get("visual_default_precision", "fp16"))
        default_int8 = False
        int8_samples = 24

    enable_int8 = (args.enable_int8 or default_int8) and not args.skip_int8
    threshold = float(
        args.threshold
        if args.threshold is not None
        else radar_cfg.get("visual_similarity_threshold", DEFAULT_SIM_THRESHOLD)
    )
    calib_dir = paths.get("sandbox_screenshots_dir", "data/processed/radar_sandbox/screenshots")

    run_export = args.export or not args.analyze_sandbox
    if run_export:
        meta = export_visual_embedder(
            onnx_path=onnx_path,
            ov_dir=ov_dir,
            image_size=image_size,
            embedding_dim=emb_dim,
            opset_version=int(ov_cfg.get("opset_version", 18)),
            device=str(ov_cfg.get("device", "CPU")),
            backbone=backbone,
            pretrained=not args.no_pretrained,
            enable_int8=enable_int8,
            calibration_dir=calib_dir,
            int8_calibration_samples=int8_samples,
        )
        fp16_art = meta["artifacts"]["fp16"]
        int8_msg = ""
        if "int8" in meta["artifacts"]:
            i8 = meta["artifacts"]["int8"]
            int8_msg = f" int8={i8['total_size_kb']}KB int8_cos={i8['min_cosine_parity']}"
        print(
            f"[VisualEmbedder:export] backbone={backbone} weights={meta['weights_source']} "
            f"onnx={meta['artifacts']['onnx']['size_kb']}KB fp16={fp16_art['total_size_kb']}KB "
            f"max_abs_diff={fp16_art['max_abs_diff']} cosine_parity={fp16_art['min_cosine_parity']}{int8_msg}"
        )

    if args.analyze_sandbox:
        summary = analyze_sandbox_reports(
            sandbox_json=paths.get("sandbox_reports_json", "data/processed/radar_sandbox/sandbox_reports.json"),
            output_json=output_json,
            ov_dir=ov_dir,
            precision=precision,
            threshold=threshold,
            image_size=image_size,
            embedding_dim=emb_dim,
            run_benchmark=not args.no_benchmark,
            backbone=backbone,
            fallback_ov_dir=paths.get("visual_embedding_dir", "models/openvino/visual")
            if backbone != "lightweight"
            else None,
        )
        st = summary["stats"]
        print(
            f"[VisualEmbedder:analyze] backbone={summary['backbone']} backend={summary['backend']} "
            f"embedded={st['screenshots_embedded']} poly_pairs={st['polymorphic_pairs_detected']} "
            f"clusters={st['visual_clusters_detected']} same_tpl_min={st['min_same_template_cosine']} "
            f"cross_benign_max={st['max_judol_vs_benign_cosine']}"
        )


if __name__ == "__main__":
    main()
