# SENTINEL

> AI-Assisted Security Assessment Platform

SENTINEL은 AI와 웹 보안 진단 엔진을 연계하여
보안 진단 과정과 결과 분석을 하나의 Android 인터페이스에서
관리할 수 있도록 개발한 보안 플랫폼입니다.

## Overview

기존 보안 진단 과정에서 여러 도구를 개별적으로 사용하고
진단 결과를 해석해야 하는 불편함에 주목했습니다.

SENTINEL은 보안 진단 작업과 AI 기반 결과 분석을
통합된 인터페이스에서 제공하는 것을 목표로 합니다.

- **개발 목적:** AI 기반 보안 진단 지원 플랫폼 구현
- **개발 형태:** 대학 프로젝트
- **주요 환경:** Android, Python, FastAPI
- **개발 상태:** 핵심 기능 구현 및 고도화 진행 중

## Screenshots

<!-- 실제 SENTINEL 실행 화면을 추가해 주세요. -->

| 메인 화면 | 진단 관리 | 결과 분석 |
|:---:|:---:|:---:|
| <img height="550" alt="스크린샷 2026-12-22 161831" src="https://github.com/user-attachments/assets/da0210d6-a5a8-4e3f-b3d8-2779aa79cc3f" /> | <img height="550" alt="스크린샷 2026-12-22 161904" src="https://github.com/user-attachments/assets/c42b4f38-53ff-4b7a-99af-50c80157884e" /> | <img height="550" alt="스크린샷 2026-12-22 162112" src="https://github.com/user-attachments/assets/af9eb861-a686-485c-9e50-fb993be9fcc8" /> |

## Key Features

### 1. 통합 보안 진단 관리
Android 애플리케이션에서 진단 대상과 작업 진행 상황을 관리합니다.

### 2. 웹 보안 진단 엔진 연계
OWASP ZAP과 백엔드를 연계하여 웹 애플리케이션의
보안 진단 결과를 수집하고 관리합니다.

### 3. AI 기반 진단 결과 분석
LLM API를 활용하여 진단 결과를 요약하고
사용자가 이해하기 쉬운 형태로 제공합니다.

### 4. 진단 결과 및 보고서 관리
진단 결과를 조회하고 보고서를 통해 확인할 수 있도록 구성합니다.

## System Architecture

```mermaid
flowchart TD
    A[Android Application] <--> B[FastAPI Backend]
    B <--> C[OWASP ZAP]
    B <--> D[LLM API]
    B <--> E[Result Storage]
```

## Tech Stack

| Category | Technology |
|---|---|
| Frontend | Kotlin, Jetpack Compose |
| Backend | Python, FastAPI |
| Security Engine | OWASP ZAP |
| AI | LLM API |
| Development | Android Studio, Git, GitHub |

## Development Challenges

### Android와 백엔드의 통합
모바일 인터페이스와 별도의 백엔드 사이에서
진단 작업 및 결과를 일관되게 관리하는 구조를 설계했습니다.

### 외부 보안 엔진 연계
보안 진단 엔진의 결과를 백엔드에서 처리하고
사용자 인터페이스에 전달하는 구조를 구현했습니다.

### AI 분석 결과의 활용
진단 결과를 단순히 나열하는 대신
사용자가 이해하기 쉬운 설명으로 제공하는 데 집중했습니다.

## Disclaimer

본 프로젝트는 대학 과제용으로 개발되었으며, 다른 사람의 사용을 허용하지 않습니다.
