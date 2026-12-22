
import time

from zap_client import (
    start_spider,
    get_spider_status,
    get_spider_results,
    stop_spider
)

TARGET = "http://localhost:3000"


if __name__ == "__main__":
    print("=== SENTINEL Spider 테스트 ===")

    try:
        # 1. Spider 시작
        result = start_spider(TARGET, max_children=50)
        scan_id = result["scan_id"]

        print("Spider 시작 성공:", result)

        # 2. 진행 상태 확인
        start_time = time.time()
        timeout = 180

        while time.time() - start_time < timeout:
            status = get_spider_status(scan_id)

            print(
                f"Spider 진행률: {status['progress']}%"
            )

            if status["completed"]:
                break

            time.sleep(2)

        else:
            print("시간 초과: Spider를 중단합니다.")
            print(stop_spider(scan_id))
            raise TimeoutError("Spider 실행 시간 초과")

        # 3. 결과 조회
        results = get_spider_results(scan_id)

        print("\n=== 탐색 결과 ===")
        print("발견한 URL 수:", results["total_urls"])

        for url in results["urls"]:
            print(url)

        print("\nSpider 테스트 완료")

    except Exception as e:
        print("Spider 테스트 실패:", e)
