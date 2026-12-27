"""A small synthetic shop warehouse for demos and tests. All data is fake.

Emails use example.com, phones use the 555-01xx fiction range, SSNs are synthetic.
"""

from __future__ import annotations

import random
import tempfile
from pathlib import Path

FIRST = ["Ava", "Liam", "Maya", "Noah", "Zoe", "Ethan", "Ira", "Leo", "Nia", "Omar", "Priya", "Sam"]
LAST = ["Shah", "Garcia", "Kim", "Okafor", "Rossi", "Nguyen", "Patel", "Smith", "Haddad", "Larsen"]
CITIES = [("Austin", "TX"), ("Denver", "CO"), ("Raleigh", "NC"), ("Portland", "OR"), ("Columbus", "OH")]
PRODUCTS = [
    ("Trail Runner Shoe", "footwear", 129.0), ("Merino Tee", "apparel", 48.0),
    ("Rain Shell", "apparel", 189.0), ("Water Bottle 1L", "gear", 22.0),
    ("Headlamp", "gear", 39.0), ("Camp Stove", "gear", 74.0), ("Wool Socks", "apparel", 18.0),
    ("Daypack 24L", "gear", 99.0),
]


def build_demo_db(path: str | Path | None = None, customers: int = 400, orders: int = 4000) -> Path:
    import duckdb

    if path is None:
        path = Path(tempfile.mkdtemp(prefix="warehouse-lens-demo-")) / "shop.duckdb"
    path = Path(path)
    if path.exists():
        path.unlink()
    rng = random.Random(42)
    con = duckdb.connect(str(path))
    con.execute(
        """CREATE TABLE customers (
             customer_id INTEGER PRIMARY KEY, first_name VARCHAR, last_name VARCHAR,
             email VARCHAR, phone VARCHAR, ssn VARCHAR, date_of_birth DATE,
             city VARCHAR, state VARCHAR, signup_date DATE, loyalty_tier VARCHAR, notes VARCHAR)"""
    )
    con.execute(
        "CREATE TABLE products (product_id INTEGER PRIMARY KEY, name VARCHAR, category VARCHAR, price DECIMAL(10,2))"
    )
    con.execute(
        """CREATE TABLE orders (
             order_id INTEGER PRIMARY KEY, customer_id INTEGER, product_id INTEGER,
             quantity INTEGER, order_date DATE, status VARCHAR, amount DECIMAL(10,2))"""
    )
    crow = []
    for i in range(1, customers + 1):
        fn, ln = rng.choice(FIRST), rng.choice(LAST)
        city, st = rng.choice(CITIES)
        note = rng.choice(
            [None, None, "prefers email", f"call back at 555-01{rng.randint(0, 9)}-{rng.randint(1000, 9999)}",
             f"alt contact {fn.lower()}.alt{i}@example.com", "VIP"]
        )
        crow.append(
            (i, fn, ln, f"{fn.lower()}.{ln.lower()}{i}@example.com",
             f"(555) 01{rng.randint(0, 9)}-{rng.randint(1000, 9999)}",
             f"{rng.randint(100, 665):03d}-{rng.randint(10, 99)}-{rng.randint(1000, 9999)}",
             f"{rng.randint(1955, 2004)}-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d}",
             city, st, f"2024-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d}",
             rng.choice(["bronze", "silver", "gold"]), note)
        )
    con.executemany("INSERT INTO customers VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", crow)
    con.executemany(
        "INSERT INTO products VALUES (?,?,?,?)", [(i + 1, *p) for i, p in enumerate(PRODUCTS)]
    )
    orow = []
    for i in range(1, orders + 1):
        pid = rng.randint(1, len(PRODUCTS))
        q = rng.choice([1, 1, 1, 2, 3])
        orow.append(
            (i, rng.randint(1, customers), pid, q,
             f"2025-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d}",
             rng.choice(["shipped", "shipped", "shipped", "returned", "cancelled"]),
             round(PRODUCTS[pid - 1][2] * q, 2))
        )
    con.executemany("INSERT INTO orders VALUES (?,?,?,?,?,?,?)", orow)
    con.execute(
        """CREATE VIEW monthly_revenue AS
           SELECT date_trunc('month', order_date) AS month, sum(amount) AS revenue, count(*) AS orders
           FROM orders WHERE status = 'shipped' GROUP BY 1 ORDER BY 1"""
    )
    con.execute("CHECKPOINT")
    con.close()
    return path
