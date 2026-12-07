"""Character-level 1D-CNN model and domain tokenizer for PALANG.IN."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Sequence

import numpy as np
import torch
import torch.nn as nn

from src.data_prep.fetch_negatives import normalize_domain

PAD_TOKEN = "<PAD>"
UNK_TOKEN = "<UNK>"
PAD_IDX = 0
UNK_IDX = 1
DEFAULT_ALPHABET = "-.0123456789abcdefghijklmnopqrstuvwxyz_"
DEFAULT_MAX_LEN = 128


def build_char_vocab(alphabet: str = DEFAULT_ALPHABET) -> dict[str, int]:
    """Build deterministic character-to-index vocabulary."""
    vocab: dict[str, int] = {PAD_TOKEN: PAD_IDX, UNK_TOKEN: UNK_IDX}
    for ch in alphabet:
        if ch not in vocab:
            vocab[ch] = len(vocab)
    return vocab


def save_vocab(
    path: Path,
    alphabet: str = DEFAULT_ALPHABET,
    max_len: int = DEFAULT_MAX_LEN,
) -> dict:
    """Persist vocabulary and tokenizer metadata to JSON."""
    char_to_idx = build_char_vocab(alphabet)
    payload = {
        "alphabet": alphabet,
        "max_len": int(max_len),
        "pad_token": PAD_TOKEN,
        "unk_token": UNK_TOKEN,
        "pad_idx": PAD_IDX,
        "unk_idx": UNK_IDX,
        "vocab_size": len(char_to_idx),
        "char_to_idx": char_to_idx,
    }
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return payload


def load_vocab(path: Path) -> tuple[dict[str, int], dict]:
    """Load vocabulary dictionary and metadata from JSON."""
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    char_to_idx = {str(k): int(v) for k, v in payload["char_to_idx"].items()}
    return char_to_idx, payload


def normalize_for_inference(domain: str) -> str:
    """Normalize a raw domain/URL consistently between training and inference."""
    return normalize_domain(domain)


def encode_domain(
    domain: str,
    max_len: int = DEFAULT_MAX_LEN,
    char_to_idx: dict[str, int] | None = None,
) -> np.ndarray:
    """Encode a single domain string into fixed-length int64 token IDs."""
    if char_to_idx is None:
        char_to_idx = build_char_vocab()
    norm = normalize_for_inference(domain)
    if len(norm) > max_len:
        head_len = max_len // 2
        tail_len = max_len - head_len
        norm = norm[:head_len] + norm[-tail_len:]

    arr = np.full((max_len,), PAD_IDX, dtype=np.int64)
    for idx, ch in enumerate(norm):
        arr[idx] = char_to_idx.get(ch, UNK_IDX)
    return arr


def encode_batch(
    domains: Sequence[str],
    max_len: int = DEFAULT_MAX_LEN,
    char_to_idx: dict[str, int] | None = None,
) -> np.ndarray:
    """Vector-encode a sequence of domains into shape `(N, max_len)` int64 array."""
    if char_to_idx is None:
        char_to_idx = build_char_vocab()
    n = len(domains)
    out = np.full((n, max_len), PAD_IDX, dtype=np.int64)
    head_len = max_len // 2
    tail_len = max_len - head_len
    get_idx = char_to_idx.get

    for row_idx, dom in enumerate(domains):
        norm = normalize_for_inference(dom)
        if not norm:
            continue
        if len(norm) > max_len:
            norm = norm[:head_len] + norm[-tail_len:]
        for col_idx, ch in enumerate(norm):
            out[row_idx, col_idx] = get_idx(ch, UNK_IDX)
    return out


@dataclass
class CharCNNConfig:
    """Hyperparameters for `CharCNN`."""

    vocab_size: int = len(build_char_vocab())
    max_len: int = DEFAULT_MAX_LEN
    embed_dim: int = 48
    kernel_sizes: tuple[int, ...] = (3, 5, 7)
    num_filters: int = 96
    proj_channels: int = 192
    fc_hidden: int = 128
    dropout: float = 0.25

    @classmethod
    def from_settings(cls, settings: dict, vocab_size: int) -> "CharCNNConfig":
        m_cfg = settings.get("model", {})
        return cls(
            vocab_size=int(vocab_size),
            max_len=int(m_cfg.get("max_len", DEFAULT_MAX_LEN)),
            embed_dim=int(m_cfg.get("embed_dim", 48)),
            kernel_sizes=tuple(int(k) for k in m_cfg.get("kernel_sizes", [3, 5, 7])),
            num_filters=int(m_cfg.get("num_filters", 96)),
            proj_channels=int(m_cfg.get("proj_channels", 192)),
            fc_hidden=int(m_cfg.get("fc_hidden", 128)),
            dropout=float(m_cfg.get("dropout", 0.25)),
        )

    def to_dict(self) -> dict:
        data = asdict(self)
        data["kernel_sizes"] = list(self.kernel_sizes)
        return data


class CharCNN(nn.Module):
    """Multi-scale Character-level 1D-CNN for zero-day domain risk scoring."""

    def __init__(self, config: CharCNNConfig) -> None:
        super().__init__()
        self.config = config
        self.embedding = nn.Embedding(
            num_embeddings=config.vocab_size,
            embedding_dim=config.embed_dim,
            padding_idx=PAD_IDX,
        )
        self.branches = nn.ModuleList(
            [
                nn.Sequential(
                    nn.Conv1d(
                        in_channels=config.embed_dim,
                        out_channels=config.num_filters,
                        kernel_size=k,
                        padding=k // 2,
                        bias=False,
                    ),
                    nn.BatchNorm1d(config.num_filters),
                    nn.ReLU(inplace=True),
                )
                for k in config.kernel_sizes
            ]
        )
        merged_channels = config.num_filters * len(config.kernel_sizes)
        self.refine = nn.Sequential(
            nn.Conv1d(
                in_channels=merged_channels,
                out_channels=config.proj_channels,
                kernel_size=3,
                padding=1,
                bias=False,
            ),
            nn.BatchNorm1d(config.proj_channels),
            nn.ReLU(inplace=True),
        )
        self.head = nn.Sequential(
            nn.Dropout(config.dropout),
            nn.Linear(config.proj_channels * 2, config.fc_hidden),
            nn.ReLU(inplace=True),
            nn.Dropout(config.dropout),
            nn.Linear(config.fc_hidden, 1),
        )

    def forward(self, input_ids: torch.Tensor) -> torch.Tensor:
        """Return raw logits of shape `(B, 1)`."""
        x = self.embedding(input_ids).transpose(1, 2)
        branch_outputs = [branch(x) for branch in self.branches]
        merged = torch.cat(branch_outputs, dim=1)
        refined = self.refine(merged)
        max_pool = torch.amax(refined, dim=2)
        mean_pool = torch.mean(refined, dim=2)
        pooled = torch.cat([max_pool, mean_pool], dim=1)
        return self.head(pooled)

    def predict_proba(self, input_ids: torch.Tensor) -> torch.Tensor:
        """Return risk probabilities in `[0.0, 1.0]` with shape `(B, 1)`."""
        return torch.sigmoid(self.forward(input_ids))

    def count_parameters(self) -> int:
        """Return total trainable and non-trainable parameter count."""
        return int(sum(p.numel() for p in self.parameters()))


class CharCNNProbWrapper(nn.Module):
    """Probability-emitting wrapper for clean ONNX & OpenVINO IR export."""

    def __init__(self, model: CharCNN) -> None:
        super().__init__()
        self.model = model

    def forward(self, input_ids: torch.Tensor) -> torch.Tensor:
        return torch.sigmoid(self.model(input_ids))


def load_pytorch_checkpoint(
    checkpoint_path: Path,
    device: str = "cpu",
) -> tuple[CharCNN, dict]:
    """Load saved PyTorch checkpoint into an eval-mode `CharCNN` model."""
    ckpt = torch.load(Path(checkpoint_path), map_location=device, weights_only=False)
    raw_cfg = dict(ckpt["model_config"])
    raw_cfg["kernel_sizes"] = tuple(int(k) for k in raw_cfg["kernel_sizes"])
    config = CharCNNConfig(**raw_cfg)
    model = CharCNN(config)
    model.load_state_dict(ckpt["state_dict"])
    model.to(device)
    model.eval()
    return model, ckpt
