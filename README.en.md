# KisaPc 2.0.4

[한국어](README.md) · [MIT](LICENSE) · Developed by 새암정보기술 (SEAM Information Technology)

KisaPc helps administrators check Windows 10 and 11 workstations against 18 PC controls in the [Korean Internet & Security Agency technical guide](https://www.kisa.or.kr/2060204/form?lang_type=KO&postSeq=22). It records individual settings, explains each result in Korean and writes HTML, CSV and JSON reports. This independent implementation has no KISA endorsement. A passing report cannot establish compliance on its own.

## First run

Use an authorized test machine with Windows PowerShell 5.1, administrator privileges and a recovery plan. Open the extracted project directory. This command checks the controls and writes reports without taking screenshots.

```powershell
.\KisaPc.ps1 -Mode Check -Ids all -NoCapture
```

Windows Update queries are enabled by default. Review [the configuration](KisaPc.config.psd1) before use on a restricted network. The bundled offline build data dates to October and November 2026. Review it against current policy before relying on results. A failed query can produce a finding, so inspect the details before acting.

## Operational limits

- Review changes individually. Automated remediation can interrupt network access, remove software and alter boot entries. The built-in restore operation cannot undo every change, including conversion to NTFS.
- Keep reports, backups and screenshots private. They can contain account identifiers, host names and local configuration.
- PC-10 and PC-11 require separate patch management. See the [Korean control specification](docs/점검기준_명세.md) and [operator guide](docs/사용설명서.md).
- The [development log](docs/변경이력.md) predates the public repository. Its historical test results are separate from the repository's static checks. The public distribution omits the corporate logo.

Read [CONTRIBUTING.md](CONTRIBUTING.md) for offline validation and reporting guidance.
