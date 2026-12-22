import os
from functools import lru_cache

from sqlalchemy import URL, create_engine, text
from sqlalchemy.engine import Engine


@lru_cache(maxsize=1)
def get_engine() -> Engine:
    password = os.environ.get("CYBERNEX_DB_PASSWORD")

    if not password:
        raise RuntimeError(
            "Database credentials are not configured."
        )

    database_url = URL.create(
        drivername="mysql+pymysql",
        username=os.environ.get(
            "CYBERNEX_DB_USER", "cybernex_app"
        ),
        password=password,
        host=os.environ.get(
            "CYBERNEX_DB_HOST", "localhost"
        ),
        port=int(os.environ.get(
            "CYBERNEX_DB_PORT", "3306"
        )),
        database=os.environ.get(
            "CYBERNEX_DB_NAME", "cybernex_db"
        ),
        query={"charset": "utf8mb4"}
    )

    return create_engine(
        database_url,
        pool_pre_ping=True,
        pool_recycle=1800,
        connect_args={
            "connect_timeout": 5,
            "read_timeout": 5,
            "write_timeout": 5
        }
    )


def check_database() -> bool:
    engine = get_engine()

    with engine.connect() as connection:
        result = connection.execute(
            text("SELECT 1")
        ).scalar_one()

    return result == 1