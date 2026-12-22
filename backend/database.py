from sqlalchemy import (
    create_engine,
    Column,
    String,
    ForeignKey,
    DateTime,
    Text,
    JSON,
    Integer
)
from sqlalchemy.orm import sessionmaker, declarative_base
from datetime import datetime


DATABASE_URL = "postgresql+psycopg2://postgres:0000@localhost:5432/sentinel_db"

engine = create_engine(DATABASE_URL)

SessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=engine
)

Base = declarative_base()


# Project Table
class Project(Base):
    __tablename__ = "projects"

    id = Column(String, primary_key=True, index=True)
    name = Column(String, nullable=False)
    target_url = Column(String, nullable=False)
    status = Column(String, default="Ready")


# Assessment Table
class Assessment(Base):
    __tablename__ = "assessments"

    id = Column(String, primary_key=True, index=True)

    project_id = Column(
        String,
        ForeignKey("projects.id"),
        nullable=False
    )

    status = Column(String, default="Pending")

    created_at = Column(
        DateTime,
        default=datetime.utcnow
    )


# Finding Table
class Finding(Base):
    __tablename__ = "findings"

    id = Column(String, primary_key=True, index=True)

    assessment_id = Column(
        String,
        ForeignKey("assessments.id"),
        nullable=False
    )

    title = Column(String, nullable=False)
    severity = Column(String, nullable=False)
    description = Column(Text, nullable=False)
    evidence = Column(Text, nullable=True)

    created_at = Column(
        DateTime,
        default=datetime.utcnow
    )


# Report Table
class Report(Base):
    __tablename__ = "reports"

    id = Column(String, primary_key=True, index=True)

    assessment_id = Column(
        String,
        ForeignKey("assessments.id"),
        nullable=False
    )

    title = Column(String, nullable=False)
    content = Column(Text, nullable=False)

    created_at = Column(
        DateTime,
        default=datetime.utcnow
    )


# Agent Task Table
class AgentTask(Base):
    __tablename__ = "agent_tasks"

    id = Column(String, primary_key=True, index=True)

    project_id = Column(
        String,
        ForeignKey("projects.id"),
        nullable=True
    )

    assessment_id = Column(
        String,
        ForeignKey("assessments.id"),
        nullable=True
    )

    task_type = Column(String, nullable=False)
    status = Column(String, default="Pending", nullable=False)

    user_request = Column(Text, nullable=False)
    project_context = Column(Text, nullable=True)

    response = Column(Text, nullable=True)
    model = Column(String, nullable=True)
    usage = Column(JSON, nullable=True)

    created_at = Column(
        DateTime,
        default=datetime.utcnow
    )

    completed_at = Column(
        DateTime,
        nullable=True
    )


# Scan Job Table
class ScanJob(Base):
    __tablename__ = "scan_jobs"

    id = Column(String, primary_key=True, index=True)

    project_id = Column(
        String,
        ForeignKey("projects.id"),
        nullable=False
    )

    assessment_id = Column(
        String,
        ForeignKey("assessments.id"),
        nullable=False
    )

    # ZAP information
    zap_scan_id = Column(String, nullable=True)
    target_url = Column(String, nullable=False)

    # Scan status
    status = Column(
        String,
        default="Pending",
        nullable=False
    )

    progress = Column(
        Integer,
        default=0,
        nullable=False
    )

    # Spider results
    discovered_urls = Column(JSON, nullable=True)
    total_urls = Column(
        Integer,
        default=0,
        nullable=False
    )

    error_message = Column(Text, nullable=True)

    created_at = Column(
        DateTime,
        default=datetime.utcnow
    )

    started_at = Column(
        DateTime,
        nullable=True
    )

    completed_at = Column(
        DateTime,
        nullable=True
    )

    # Active Scan information
    active_scan_id = Column(String, nullable=True)

    active_scan_progress = Column(
        Integer,
        default=0,
        nullable=False
    )

    # ZAP Alerts
    zap_alerts = Column(JSON, nullable=True)
    total_alerts = Column(
        Integer,
        default=0,
        nullable=False
    )

    phase = Column(
        String,
        default="Spider",
        nullable=False
    )
