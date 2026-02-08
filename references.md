# References

## Primary Sources

### Government & Regulatory
- **과학기술정보통신부 (MSIT)**. (2025.04.29). "단말기 고유식별번호(IMEI) 유출은 없었음 — SKT 침해사고 1차 조사결과 발표." [Press Release]
- **개인정보보호위원회 (PIPC)**. (2025.04.22). "SK텔레콤(주) 고객 정보 유출 사고 관련 조사 착수." [Press Release]
- **한국인터넷진흥원 (KISA)**. (2025.04.25). "최근 해킹공격에 악용된 악성코드, IP 등 위협정보 공유 및 주의 안내." [Security Advisory]
  - IoC: IP `165.232.174.130`, associated malware hashes

### Threat Intelligence
- **Mercês, F.** (2025.04.14). "BPFDoor's Hidden Controller Used Against Asia, Middle East Targets." *Trend Micro Research*.  
  https://www.trendmicro.com/en_us/research/25/d/bpfdoor-hidden-controller.html
- **PwC**. (2021). "Cyber Threats 2021: A Year in Retrospect." *PwC Threat Intelligence*.
  - First public attribution of BPFDoor to Red Menshen threat group

### Academic & Expert Analysis
- **김용대**. (2025). "SKT 해킹 사건 유심 보안 관련 FAQ." 연세대학교.
- **국가관리연구원**. (2025.05.13). "정보보호체계의 총체적 부실 드러낸 SK텔레콤 유심 해킹 사태." *국가관리 BRIEF 115호*.

## Technical Standards

### 3GPP Specifications
- **3GPP TS 23.003**: Numbering, addressing and identification (IMSI, MSISDN structure)
- **3GPP TS 33.102**: 3G Security — Security architecture (Ki, AKA protocol, Milenage algorithm)
- **3GPP TS 33.501**: Security architecture and procedures for 5G System (AUSF, UDM roles)
- **3GPP TS 23.008**: Organization of subscriber data (HSS data model)

### ITU-T Standards
- **ITU-T E.212**: International identification plan for public networks and subscriptions (IMSI format)
- **ITU-T E.118**: International telecommunication charge card numbering (ICCID format)
- **ITU-T E.164**: International public telecommunication numbering plan (MSISDN format)
- **ISO/IEC 7812**: Identification cards — Identification of issuers (Luhn algorithm for ICCID)

### BPF / Linux Kernel
- **McCanne, S. & Jacobson, V.** (1993). "The BSD Packet Filter: A New Architecture for User-level Packet Capture." *USENIX Winter Conference*.
- Linux kernel documentation: `Documentation/networking/filter.txt` (cBPF), `Documentation/bpf/` (eBPF)

## Related Incidents

- **LG U+ 개인정보 유출** (2023): 개인정보보호위원회 조사 — similar subscriber data exposure leading to secondary fraud
- **Salt Typhoon / Chinese telecom APT campaigns** (2024-2025): Related APT activity targeting global telecom infrastructure

## Tools Referenced

- `bpftool`: Linux kernel BPF program management utility
- `tcpdump` / `tshark` / Wireshark: Packet capture and analysis
- PySIM / pyScard: SIM card interface libraries (referenced for educational context only)
- sysmocom sysmoSIM-GR1: Programmable SIM card (referenced in SKT breach analysis context)
