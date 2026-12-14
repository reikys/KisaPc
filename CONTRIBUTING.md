# 기여 안내 / Contributing

공개 이슈에는 Windows 에디션과 빌드, PowerShell 버전, 해당 PC 항목, 예상 동작과 실제 동작만 적어 주세요. 예시는 가상의 계정과 경로로 바꾸세요. 원본 보고서, 로그, 정책 파일, 화면 캡처 또는 백업을 첨부하지 마세요.

Report a control ID, Windows build and edition, PowerShell version, expected result and observed behavior. Use synthetic examples. Never upload real configuration, reports, screenshots, logs or backups.

## 소스 검사 / Static checks

```powershell
pwsh -NoProfile -File ./tests/Validate-Source.ps1
```

검사기는 도구를 실행하지 않고 구문, 인코딩, 버전, 항목 번호, 점검·조치 함수와 명세의 일치 여부를 확인합니다. 조치 로직을 수정할 때는 격리된 Windows 테스트 환경에서 확인한 범위와 확인하지 못한 범위를 나눠 적어 주세요.

The validator parses source without loading the tool. It checks syntax, encoding, version, the control list and handler coverage. When proposing behavioral changes, state which cases you tested on an isolated Windows machine and which remain untested. Update the specification together with any changes to the criteria.
