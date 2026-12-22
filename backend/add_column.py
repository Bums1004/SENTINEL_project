from sqlalchemy import inspect, text
from database import engine

inspector = inspect(engine)

columns = [
    column["name"]
    for column in inspector.get_columns("agent_tasks")
]

print("기존 컬럼:", columns)

if "assessment_id" not in columns:
    with engine.begin() as conn:
        conn.execute(text("""
            ALTER TABLE agent_tasks
            ADD COLUMN assessment_id VARCHAR
            REFERENCES assessments(id)
        """))

    print("assessment_id 컬럼 추가 완료")
else:
    print("assessment_id 컬럼이 이미 존재합니다.")

updated_columns = [
    column["name"]
    for column in inspect(engine).get_columns("agent_tasks")
]

print("변경 후 컬럼:", updated_columns)
