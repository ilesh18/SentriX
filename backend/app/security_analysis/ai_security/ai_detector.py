import re
from typing import List, Tuple

from app.security_analysis.ai_security.models import AiComponentInfo

AI_SIGNATURES: List[Tuple[str, str, str]] = [
    (r"\bfrom\s+groq\b|\bimport\s+groq\b|AsyncGroq\(", "Groq", "provider"),
    (r"\bfrom\s+openai\b|\bimport\s+openai\b", "OpenAI", "provider"),
    (r"\bfrom\s+anthropic\b|\bimport\s+anthropic\b", "Anthropic", "provider"),
    (r"\blanggraph\b", "LangGraph", "framework"),
    (r"\blangchain\b", "LangChain", "framework"),
    (r"\bllama_index\b", "LlamaIndex", "framework"),
    (r"\bfaisss?\b|\bchromadb\b|\bpinecone\b", "VectorDB", "vector_db"),
]


def detect_ai_components(source: str, rel_path: str) -> List[AiComponentInfo]:
    """Detect AI/LLM providers, frameworks, and vector DBs from source code."""
    found: List[AiComponentInfo] = []
    seen = set()
    for pattern, name, category in AI_SIGNATURES:
        if re.search(pattern, source, flags=re.IGNORECASE):
            key = (name, rel_path)
            if key not in seen:
                seen.add(key)
                found.append(
                    AiComponentInfo(
                        name=name,
                        category=category,
                        file_path=rel_path,
                        confidence="Confirmed",
                    )
                )
    return found
