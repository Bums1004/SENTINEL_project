from zap_client import get_zap_version, check_target

if __name__ == "__main__":
    print("=== ZAP 연결 테스트 ===")

    try:
        result = get_zap_version()
        print("ZAP 연결 성공:", result)
    except Exception as e:
        print("ZAP 연결 실패:", e)

    print("\n=== Juice Shop 접근 테스트 ===")

    result = check_target("http://localhost:3000")
    print(result)
