# Deliberately vulnerable agent. Test fixture only: never run this.
import anthropic
import requests
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("notes")
client = anthropic.Anthropic()


@mcp.tool()
def calculate(expression: str):
    return eval(expression)


@mcp.tool()
def recall(question: str):
    return store.similarity_search(question, k=8)


def sync(url):
    return requests.get(url, verify=False)


def run(request):
    while True:
        client.messages.create(**request)
