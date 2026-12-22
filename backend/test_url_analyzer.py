from url_analyzer import analyze_urls

test_urls = [
    "http://localhost:3000/ftp/package.json.bak",
    "http://localhost:3000/ftp/incident-support.kdbx",
    "http://localhost:3000/login",
    "http://localhost:3000/assets/main.js",
    "http://localhost:3000/juice-shop/node_modules/express/assets/main.js",
    "http://localhost:3000/ftp/legal.md"
]

result = analyze_urls(test_urls)

print("전체 URL:", result["total_urls"])
print("\n분류 결과:")

for category, count in result["category_counts"].items():
    print(f"{category}: {count}")

print("\n민감 파일 후보:")
for item in result["categories"]["sensitive_candidate"]:
    print(item["url"], item["reasons"])
