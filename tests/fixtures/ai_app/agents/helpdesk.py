# Fixture: a Python helpdesk agent on LangChain tools. Never run.
import requests
from langchain_core.tools import tool


@tool
def lookup_customer(email: str) -> dict:
    """Find a customer by email."""
    with connect() as cursor:
        cursor.execute("SELECT * FROM customers WHERE email = %s", (email,))
        return cursor.fetchone()


@tool
def fetch_page(url: str) -> str:
    """Read any web page."""
    return requests.get(url).text


@tool
def shop_status() -> str:
    """The shop's own status page."""
    return requests.get("https://status.example.com/api").text


def connect():
    raise NotImplementedError
