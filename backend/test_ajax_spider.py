from zap_client import (
    start_ajax_spider,
    get_ajax_spider_status,
    get_ajax_spider_results,
    stop_ajax_spider
)
import time

TARGET = "http://localhost:3000"

if __name__ == "__main__":
    print("=== Client Spider (Ajax Spider) Test ===")
    try:
        start_res = start_ajax_spider(TARGET)
        print("Started:", start_res)
        
        # Poll status
        for i in range(10):
            status = get_ajax_spider_status()
            print(f"Status [{i}]:", status)
            if status["completed"]:
                break
            time.sleep(2)
        else:
            print("Stopping ajax spider due to timeout...")
            print(stop_ajax_spider())
            
        results = get_ajax_spider_results(TARGET)
        print("Results count:", results["total_urls"])
        print("Sample URLs:", results["urls"][:10])
        print("Client Spider test completed successfully!")
    except Exception as e:
        print("Client Spider test failed:", e)
