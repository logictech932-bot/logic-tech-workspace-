from typing import Any
import requests
import os

# MEMBER 1 API hai yeh 

MEMBER_1_API_URL = os.getenv(
    "MEMBER_1_API_URL",
    "http://localhost:8000/api/member1"
)

MEMBER_1_API_KEY = os.getenv("MEMBER_1_API_KEY")


def member_1_api_tool(user_input: str):
    """
    Send user request to Member 1 API.
    """

    headers = {
        "Content-Type": "application/json"
    }

    if MEMBER_1_API_KEY:
        headers["Authorization"] = f"Bearer {MEMBER_1_API_KEY}"

    payload = {
        "input": user_input
    }

    response = requests.post(
        MEMBER_1_API_URL,
        json=payload,
        headers=headers,
        timeout=30
    )

    response.raise_for_status()

    return response.json()


# CALCULATOR


def add(a: float, b: float) -> float:
    return a + b


def subtract(a: float, b: float) -> float:
    return a - b


def multiply(a: float, b: float) -> float:
    return a * b


def divide(a: float, b: float) -> float:

    if b == 0:
        raise ValueError("Cannot divide by zero.")

    return a / b


def calculator_tool(
    operation: str,
    a: float,
    b: float
) -> float:

    operations = {
        "add": add,
        "subtract": subtract,
        "multiply": multiply,
        "divide": divide
    }

    operation = operation.lower().strip()

    if operation not in operations:
        raise ValueError(
            "Unsupported calculator operation."
        )

    return operations[operation](a, b)



# MOCK SEARCH HAI


SEARCH_DATA = {

    "python":
        "Python is a high-level programming language used "
        "for web development, automation, data science, AI "
        "and machine learning.",

    "dbms":
        "DBMS stands for Database Management System. "
        "It is software used to store, manage and retrieve data.",

    "ai":
        "Artificial Intelligence is a field of computer "
        "science that enables machines to perform tasks "
        "requiring human-like intelligence."
}


def mock_search_tool(topic: str) -> str:

    topic = topic.lower().strip()

    return SEARCH_DATA.get(
        topic,
        "No information found for this topic."
    )



# MOCK DATABASE HAI


EMPLOYEE_DATABASE = {

    "E101": {
        "name": "Rahul",
        "department": "AI/ML",
        "salary": 50000
    },

    "E102": {
        "name": "Priya",
        "department": "Database",
        "salary": 45000
    },

    "E103": {
        "name": "Amit",
        "department": "Software",
        "salary": 55000
    }
}


def mock_database_tool(
    employee_id: str
) -> dict[str, Any] | str:

    employee_id = employee_id.upper().strip()

    return EMPLOYEE_DATABASE.get(
        employee_id,
        "Employee not found."
    )