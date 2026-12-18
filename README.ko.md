<p align="center"><img src="assets/rivet.svg" width="96" alt="빗장을 걸어 잠근 R"></p>
<h1 align="center">Rivet</h1>
<p align="center">An open-source application protection framework for native software.</p>

Rivet은 배포 파일의 서명을 검증하고, 등록한 기기에만 서버의 실행 프로필을 제공하는 실험 단계의 SDK입니다. Rust CLI 패키지명은 `rivet-native`, 명령어는 `rivet`입니다.

| 하고 싶은 일 | 시작할 곳 |
| --- | --- |
| Rust 앱에서 파일이나 바이트 검증 | [서명 검증 라이브러리](crates/verify/README.md) |
| 기기별 공개키 등록과 일회용 요청 서명 | [기기 인증](crates/device/README.md) |
| 서버에서 실행 프로필 접근 제어 | [Axum 예제](server/README.md) |
| 실행 요청에 연결된 TPM 서명과 측정값 확인 | [가상 TPM 예제](server/README.md#require-a-tpm-quote-in-the-lab) |
| Tauri 앱 시작 시 리소스 확인 | [Tauri 연동](integrations/tauri/README.md) |
| Swift와 Java에서 서명 검증 및 기기 인증 | [iOS와 Android 연동](integrations/mobile/README.md) |

## 파일 서명과 검증

Rust 1.88 이상과 해당 운영체제의 링커가 필요합니다. Windows에서는 MSVC 빌드 도구를 설치하세요.

```sh
cargo build --locked
cargo run --locked -- init demo-keys
cargo run --locked -- sign fixtures/price.rs demo-keys/signing.pk8 demo.sig
cargo run --locked -- verify fixtures/price.rs demo-keys/verify.pub demo.sig
```

성공하면 `Signature valid for this file and key.`가 표시됩니다. 실제 검사할 때는 `fixtures/price.rs` 대신 최종 배포 파일의 경로를 사용하세요. 기존 출력 파일은 덮어쓰지 않습니다.

- `signing.pk8`은 암호화되지 않은 서명용 개인키입니다. 개인키를 안전한 폴더에 보관하고 배포본에서 제외하세요.
- `verify.pub`는 검증용 공개키입니다. 신뢰할 수 있는 별도 경로로 받아 고정해야 합니다. 공격자가 공개키까지 바꿀 수 있으면 변조 파일에도 자신이 만든 유효한 서명을 붙일 수 있습니다.
- `demo.sig`는 파일과 함께 배포할 수 있는 서명입니다. Windows Authenticode, Tauri 업데이트 서명과는 별도 형식입니다.

검증 성공은 지정한 공개키와 파일 바이트에 관한 결과입니다. 실행 중인 프로세스와 기기의 신뢰성, 현재 버전의 사용 권한은 따로 확인해야 합니다.

## 기기와 서버 간 인증

Python 3와 OpenSSL 3을 설치한 환경에서 아래 명령을 실행하세요. Windows에서는 실행 파일 경로에 `.exe`를 붙이세요.

```sh
cargo build --locked -p rivet-server
python3 server/examples/launch.py target/debug/rivet-server
```

예제는 임시 기기 키를 등록하고 로컬 서버를 띄웁니다. 유효한 요청에 프로필을 한 번 반환하고 재사용, 다른 테넌트의 요청, 권한 회수 후 접근을 거부합니다.

Docker가 있으면 같은 서버에서 가상 TPM 증명도 확인할 수 있습니다.

```sh
docker build --tag rivet-swtpm:lab server/examples/swtpm
python3 -B server/examples/attested_launch.py target/debug/rivet-server rivet-swtpm:lab
```

서버는 등록한 증명 키로 서명을 검증하고, 해당 요청과 PCR 0·7 측정값이 정책에 맞는지 확인합니다. 예제는 PCR 7을 바꾼 뒤 유효한 서명이 있어도 접근이 거부되는지 검사합니다.

서버는 자신이 제공하는 데이터의 접근을 통제합니다. 로컬 실행이나 역공학을 완전히 차단할 수는 없습니다. 실제 TPM의 출처 확인과 Apple App Attest, Android Play Integrity 연동은 [후속 연구](docs/attestation.md)로 남아 있습니다.

## 이름을 바꾸면 컴파일 결과도 바뀔까

```sh
cargo run --locked -- demo
cargo run --locked --example compare
```

예제는 작은 가격 계산 함수에서 매개변수와 지역 변수 이름을 바꿉니다. 원래 이름의 대응표만 AES-256-GCM으로 암호화합니다. 함수 이름과 숫자, 조건식이 그대로 보입니다. `compare`는 위의 `cargo build --locked` 실행 후 사용하며, 고정된 예제의 원본·변환본·복원본을 같은 조건으로 컴파일하고 오브젝트 파일을 비교합니다.

```sh
cargo run --locked -- keygen demo.key
cargo run --locked -- mask fixtures/price.rs demo.key demo-output
cargo run --locked -- restore demo-output demo.key restored.rs
```

독립적인 정수·불리언 함수 하나만 지원합니다. 프로젝트 전체나 설치 파일을 변환하지 않습니다. 복원하려면 `demo.key`, `demo-output/names.rvn`, 수정하지 않은 `demo-output/masked.rs`가 필요합니다. 원래 식별자를 복원하되 공백과 주석은 보존하지 않습니다.

[영어 설명](README.md) · [보안 범위](SECURITY.md) · [개발 계획](ROADMAP.md) · [기여 방법](CONTRIBUTING.md)
