"""Runnable Deep Agents example backed by a Codewire VM sandbox.

Prerequisites:
    pip install langchain-codewire
    export CODEWIRE_API_KEY=...
    export ANTHROPIC_API_KEY=...   # or another provider supported by LangChain

Run:
    python examples/deep_agent_quickstart.py
"""

from __future__ import annotations

import os

from deepagents import create_deep_agent
from langchain_core.messages import HumanMessage

from langchain_codewire import CodewireSandbox


def main() -> None:
    model = os.environ.get("DEEPAGENTS_MODEL", "anthropic:claude-sonnet-4-5")
    image = os.environ.get("CODEWIRE_SANDBOX_IMAGE", "python:3.12-slim")
    network_policy = os.environ.get("CODEWIRE_NETWORK_POLICY")

    with CodewireSandbox.create(
        image=image,
        network_policy=network_policy,
        labels={"integration": "langchain-codewire", "example": "quickstart"},
    ) as backend:
        print(f"Created Codewire sandbox: {backend.id}")
        agent = create_deep_agent(model=model, backend=backend)
        result = agent.invoke(
            {
                "messages": [
                    HumanMessage(
                        content=(
                            "Create /workspace/hello.py that prints the Python version "
                            "and 'hello from codewire', run it, and report the output."
                        )
                    )
                ]
            }
        )
        final_message = result["messages"][-1]
        print(final_message.content)


if __name__ == "__main__":
    main()
