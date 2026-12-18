"""Modular tab renderer for the PALANG.IN dashboard."""

from __future__ import annotations

from src.dashboard.shared import *  # noqa: F401,F403


def _render_router_guide_tab(cfg: dict, db: FirewallDB) -> None:
    dns_cfg = cfg.get("dns_firewall", {})
    live_svc = db.get_service_status(stale_after_sec=20.0)
    prev_ip = st.session_state.get("palang_last_known_lan_ip")
    net_diag = get_network_diagnostics(previous_lan_ip=prev_ip)
    local_ip = net_diag["primary_lan_ip"]
    st.session_state["palang_last_known_lan_ip"] = local_ip

    _render_section_heading("Panduan Router DNS Lokal", "router")

    with st.container(border=True):
        st.markdown(
            f'<div class="palang-card-title">{render_svg_icon("activity", size=17)}'
            f"<span>{tr('Diagnostik Jaringan &amp; Status Server Langsung', 'Network Diagnostics &amp; Live Server Status')}</span></div>",
            unsafe_allow_html=True,
        )
        svc_lbl = (
            f"{tr('Aktif', 'Active')} ({live_svc.get('host')}:{live_svc.get('port')})"
            if live_svc.get("is_alive")
            else f"Standby (Port {dns_cfg.get('port', 53)} / 5353)"
        )
        iface_list = ", ".join(net_diag.get("all_lan_ipv4") or [local_ip])
        st.markdown(
            '<div class="palang-inline-metrics cols-3">'
            f'<div><div class="palang-im-lbl">IPv4 LAN Server</div><div class="palang-im-val">{html.escape(local_ip)}</div></div>'
            f'<div><div class="palang-im-lbl">DNS Listener (UDP+TCP)</div><div class="palang-im-val">{html.escape(svc_lbl)}</div></div>'
            f'<div><div class="palang-im-lbl">{tr("Antarmuka Terdeteksi", "Detected Interfaces")}</div>'
            f'<div class="palang-im-val">{net_diag.get("interface_count", 1)} {tr("adaptor", "adapters")}</div>'
            f'<div class="palang-im-sub">{html.escape(iface_list)}</div></div>'
            "</div>",
            unsafe_allow_html=True,
        )
        if net_diag.get("warnings"):
            for warn in net_diag["warnings"]:
                disp_warn = warn
                if get_lang() == "EN":
                    disp_warn = (
                        disp_warn.replace("Terdeteksi ", "Detected ")
                        .replace(" antarmuka IPv4 (", " IPv4 interfaces (")
                        .replace("); pastikan router memakai ", "); ensure your router uses ")
                        .replace("IP LAN berubah dari ", "LAN IP changed from ")
                        .replace(" menjadi ", " to ")
                    )
                st.warning(disp_warn, title=tr("Peringatan antarmuka jaringan", "Network interface warning"))
        else:
            st.caption(
                tr(
                    f"Router dapat langsung menunjuk ke IPv4 LAN tunggal `{local_ip}` sebagai Primary DNS.",
                    f"Router can point directly to the single LAN IPv4 `{local_ip}` as Primary DNS.",
                )
            )

    st.markdown(
        tr(
            f"""
        1. **Jalankan DNS Server (Administrator):** `scripts\\run_dns.bat` (`0.0.0.0:53`) atau `--port 5353` untuk uji non-Admin.
        2. **Atur Router (contoh TP-Link AC1200):** Isi **Primary DNS = `{local_ip}`**, kosongkan Secondary DNS, dan nonaktifkan **IPv6**.
        3. **Buka Firewall Windows:** Jalankan `scripts\\setup_firewall_port53.bat` sebagai Administrator.
        4. **Verifikasi dari Klien:**
        """,
            f"""
        1. **Start DNS Server (Administrator):** `scripts\\run_dns.bat` (`0.0.0.0:53`) or `--port 5353` for non-Admin testing.
        2. **Configure Router (e.g. TP-Link AC1200):** Set **Primary DNS = `{local_ip}`**, leave Secondary DNS blank, and disable **IPv6**.
        3. **Open Windows Firewall:** Run `scripts\\setup_firewall_port53.bat` as Administrator.
        4. **Verify from Client:**
        """,
        )
    )
    st.code(
        tr(
            f"nslookup google.com {local_ip}          # Diteruskan ke {dns_cfg.get('upstream_dns', '1.1.1.1')}\n"
            f"nslookup slotgacor88-demo.pages.dev {local_ip}  # Diblokir -> 0.0.0.0",
            f"nslookup google.com {local_ip}          # Forwarded to {dns_cfg.get('upstream_dns', '1.1.1.1')}\n"
            f"nslookup slotgacor88-demo.pages.dev {local_ip}  # Blocked -> 0.0.0.0",
        ),
        language="powershell",
    )
    st.caption(
        tr(
            "Batasan Responsible AI: perangkat yang mengaktifkan VPN, Private DNS / DoH eksternal, "
            "atau memakai paket data seluler akan memintas DNS router lokal.",
            "Responsible AI Limitation: devices using VPN, external Private DNS / DoH, "
            "or cellular data will bypass the local router DNS.",
        )
    )
