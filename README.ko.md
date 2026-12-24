# Corundum (컴파일 타임 검증 eBPF 바이트코드 어셈블러 & CFG 검증기)

[English](README.md) · [라이선스](LICENSE)

Corundum은 순수 Zig의 컴파일 타임 메타프로그래밍(`comptime`)을 통해 리눅스 eBPF / BPF 확장 명령어 시퀀스를 인코딩, 디스어셈블 및 정형 검증하는 도메인 특화 어셈블러이자 제어 흐름 안전성 검증기입니다.

## 아키텍처 개요

- **컴파일 타임 안전성 검증**: eBPF 레지스터 세트(R0~R10) 및 방향성 비순환 그래프(DAG) 불변식을 Zig 타입 시스템 내에 직접 모델링합니다. 순환 점프, 비정렬 64비트 메모리 로드, 미초기화 레지스터 읽기가 감지되면 바이너리 출력 전에 컴파일 에러를 발생시킵니다.
- **철저한 태그 유니언(Tagged Union)**: ALU, 분기, 메모리, 시스템 호출 명령어를 `union(enum)` 변형으로 정의하여 모든 명령어 종류의 처리를 컴파일러가 확인합니다.
- **제로 외부 의존성**: 독립 실행형 CLI 검증 바이너리와 C-ABI 공유 라이브러리(`libcorundum.so` / `libcorundum.dylib`)를 단일 빌드 스텝(`zig build`)으로 생성합니다.
- **적대적 DAG 방어**: 최대 명령어 길이를 제한하고 항상 전진하는 분기 불변식을 강제하여 무한 루프 공격을 사전에 방지합니다.

## 빌드 및 검증

```bash
# 컴파일 타임 정형 증명 단위 테스트 실행
zig build test

# 고속 릴리스 CLI 유틸리티 및 공유 라이브러리 빌드
zig build -Doptimize=ReleaseFast
```

## C-ABI 인터페이스

```c
int32_t corundum_verify_bytecode(const uint8_t* code_ptr, size_t code_len);
size_t corundum_disassemble_instruction(const uint8_t* inst_ptr, char* out_buf, size_t buf_cap);
```

## 0.2.0 변경 사항

- LLVM/커널 BPF 문법의 심볼릭 어셈블러(레이블, `ld_imm64`, `jmp32`, 바이트 스왑)와 디스어셈블러
- RFC 9669 바이트 인코딩/디코딩
- 경로 민감 검증기: 분기별 레지스터/스택 초기화, 스택 경계, 0 나눗셈 증명(`--strict-div`), 읽기 전용 컨텍스트, 컨텍스트 크기 제한(`--ctx-size`)
- 검증을 통과한 프로그램만 실행하는 레퍼런스 VM (컴파일 타임 실행 가능)
- CLI: `verify`, `assemble`, `disasm`, `run`, `selftest` (`--json` 지원)
- C-ABI: `corundum_verify_bytecode`, `corundum_disassemble_slice`, `corundum_execute_bytecode` 등

## 동작 참고

- 숫자 점프(`goto +3`)는 LLVM과 커널처럼 8바이트 슬롯 단위입니다(`ld_imm64`는 2슬롯). `;`, `#`, `//` 뒤는 주석입니다.
- `goto +0`은 역방향 점프처럼 거부됩니다. 32비트 나눗셈의 `--strict-div` 증명에는 알려진 상수가 필요합니다.
- `--strict-div` 없이 0으로 나누면 VM은 RFC 9669대로 몫 0, 나머지는 피제수를 반환합니다.
- 미지원: atomic, `gotol`, `may_goto`, 부호 있는 나눗셈, 부호 확장 이동/로드, 맵 fd, BPF 함수 간 호출

## 라이선스

MIT License. Copyright (c) 2026 Jeong Hoon Kim (Aether Systems & Research Lab).
