from sqlalchemy import inspect, text
from database import engine

inspector = inspect(engine)

columns = [
    column["name"]
    for column in inspector.get_columns("scan_jobs")
]

print("기존 컬럼:", columns)

with engine.begin() as conn:
    if "zap_alerts" not in columns:
        conn.execute(text("""
            ALTER TABLE scan_jobs
            ADD COLUMN zap_alerts JSON
        """))
        print("zap_alerts 컬럼 추가 완료")
    else:
        print("zap_alerts 컬럼이 이미 존재합니다.")

    if "total_alerts" not in columns:
        conn.execute(text("""
            ALTER TABLE scan_jobs
            ADD COLUMN total_alerts INTEGER DEFAULT 0 NOT NULL
        """))
        print("total_alerts 컬럼 추가 완료")
    else:
        print("total_alerts 컬럼이 이미 존재합니다.")

updated_columns = [
    column["name"]
    for column in inspect(engine).get_columns("scan_jobs")
]

print("변경 후 컬럼:", updated_columns)