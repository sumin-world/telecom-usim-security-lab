# telecom-usim-security-lab

> Defensive security research on telecom subscriber identity systems & kernel-level backdoor detection, inspired by the 2025 SK Telecom USIM breach.

[한국어](#한국어) | [English](#english)

---

## English

### Background

In April 2025, SK Telecom's Home Subscriber Server (HSS) was compromised via **BPFDoor** — a Linux backdoor that abuses Berkeley Packet Filter to evade firewalls and port scanning. Approximately 25 million subscribers' USIM authentication data (IMSI, ICCID, Ki) was exfiltrated, enabling potential SIM cloning and SMS-based 2FA hijacking.

This repository extends a team research report (USIS 3rd Cohort, 2025) with **code-based technical analysis** focused on:

1. **HSS/UDM data structure parsing** — 3GPP-spec validation of subscriber identity fields
2. **BPFDoor detection toolkit** — IoC scanning, magic packet detection, process masquerade identification
3. **cBPF filter educational demo** — how kernel-level packet filters enable covert C2 channels

### Repository Structure

```
hss_udm_parsing/
├── parser.py              # IMSI/ICCID/MSISDN validator with 3GPP spec checks
├── sample_data.json       # Synthetic subscriber records (all data is fictional)
└── README.md

bpf_backdoor_detection/
├── detect_bpfdoor.py      # BPFDoor IoC scanner (process names, PID files, magic bytes)
├── scan_pcap_magic.py     # PCAP analyzer for BPFDoor activation packets
├── detect_bpf_filters.sh  # Enumerate loaded BPF programs & socket filters
├── sample.pcap            # (generate with included script) test capture
└── README.md

docs/
├── bpfdoor_technical_notes.md   # BPFDoor mechanism deep-dive
└── references.md                # Public sources & further reading
```

### Quick Start

```bash
git clone https://github.com/sumin-world/telecom-usim-security-lab.git
cd telecom-usim-security-lab

# HSS/UDM data parsing
python3 hss_udm_parsing/parser.py --input hss_udm_parsing/sample_data.json

# BPFDoor IoC scan (requires Linux, some checks need root)
python3 bpf_backdoor_detection/detect_bpfdoor.py
python3 bpf_backdoor_detection/scan_pcap_magic.py --pcap <capture.pcap>

# BPF filter enumeration
sudo bash bpf_backdoor_detection/detect_bpf_filters.sh
```

### Ethics & Disclaimer

- All code is for **education and defensive research only**.
- No confidential materials from the original report are included.
- No offensive payloads, SIM cloning tools, or exploitation code.
- **Do not** run detection scripts on systems you don't own.
- The author assumes no liability for misuse.

### References

See [`docs/references.md`](docs/references.md) for full citations.

Key sources: Trend Micro (2025) BPFDoor analysis, KISA security advisory (2025.04.25), MSIT press release (2025.04.29), PwC Cyber Threats 2021.

### License

MIT — see [LICENSE](LICENSE).

---

## 한국어

### 배경

2025년 4월 SK텔레콤 HSS 서버가 **BPFDoor** 악성코드를 통해 침해되어 약 2,500만 가입자의 USIM 인증 정보(IMSI, ICCID, Ki)가 유출되었습니다.

본 저장소는 국가정보학 학회 USIS 3기에서 작성한 팀 보고서를 기반으로, **코드 중심의 기술 분석**을 확장한 개인 연구입니다.

### 주요 내용

1. **HSS/UDM 가입자 데이터 파싱** — 3GPP 규격 기반 IMSI/ICCID 구조 검증
2. **BPFDoor 탐지 도구** — IoC 스캔, 매직 패킷 탐지, 프로세스 위장 식별
3. **cBPF 필터 교육 데모** — 커널 레벨 패킷 필터가 어떻게 C2 채널을 형성하는지 분석

### 윤리 선언

- 모든 코드는 **교육 및 방어 연구 목적**입니다.
- 원본 보고서의 기밀 내용은 포함되어 있지 않습니다.
- 공격 도구나 SIM 복제 코드를 포함하지 않습니다.

---

**Author**: 김수민 ([@sumin-world](https://github.com/sumin-world))  
**Context**: USIS (University Student Intelligence Society) 3rd Cohort, 2025  
**Topics**: `telecom-security` `bpf` `kernel-backdoor` `usim` `incident-analysis` `defensive-security`
