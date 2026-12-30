"""Lightweight offline TF-IDF/BM25-style RAG retriever with retrieval-gap reporting."""
from collections import Counter
import json
import math
from pathlib import Path
import re

from maestro.config import BASE_DIR

DEFAULT_KB_PATH = BASE_DIR / "knowledge" / "security_kb.json"
TOKEN_RE = re.compile(r"[a-z0-9._:/-]+")


def _tokenize(text: str) -> list[str]:
    return [tok for tok in TOKEN_RE.findall(text.lower()) if len(tok) >= 2]


class RAGKnowledgeBase:
    """Indexes MITRE ATT&CK, CWE, security policies, and SOAR playbooks locally."""

    def __init__(self, kb_path: Path | str = DEFAULT_KB_PATH):
        self.kb_path = Path(kb_path)
        self.docs = json.loads(self.kb_path.read_text(encoding="utf-8"))
        self.doc_tokens = [
            _tokenize(f"{d['title']} {' '.join(d.get('tags', []))} {d['content']}")
            for d in self.docs
        ]
        self.doc_counts = [Counter(tokens) for tokens in self.doc_tokens]
        self.doc_freq: Counter = Counter()
        for counts in self.doc_counts:
            for token in counts:
                self.doc_freq[token] += 1
        self.avg_len = (
            sum(len(t) for t in self.doc_tokens) / max(len(self.doc_tokens), 1)
        )

    def retrieve(
        self,
        query: str,
        top_k: int = 5,
        min_score: float = 0.25,
        categories: set[str] | None = None,
    ) -> dict:
        """Return ranked excerpts and explicit retrieval gaps when coverage is weak."""
        q_tokens = _tokenize(query)
        if not q_tokens:
            return {"results": [], "retrieval_gaps": ["empty_query"]}

        n_docs = len(self.docs)
        k1, b = 1.5, 0.75
        scored = []

        for idx, doc in enumerate(self.docs):
            if categories and doc.get("category") not in categories:
                continue
            tf_map = self.doc_counts[idx]
            dl = max(len(self.doc_tokens[idx]), 1)
            score = 0.0
            for tok in q_tokens:
                tf = tf_map.get(tok, 0)
                if not tf:
                    continue
                df = self.doc_freq.get(tok, 1)
                idf = math.log(1.0 + (n_docs - df + 0.5) / (df + 0.5))
                denom = tf + k1 * (1.0 - b + b * dl / self.avg_len)
                score += idf * (tf * (k1 + 1.0)) / denom
            if score >= min_score:
                scored.append((score, doc))

        scored.sort(key=lambda item: item[0], reverse=True)
        results = [
            {
                "id": doc["id"],
                "category": doc["category"],
                "title": doc["title"],
                "score": round(score, 3),
                "excerpt": doc["content"],
            }
            for score, doc in scored[:top_k]
        ]

        # Explicit retrieval-gap detection (Slide 18 / Fig 6).
        found_cats = {r["category"] for r in results}
        gaps = []
        if not results:
            gaps.append("no_relevant_knowledge_found")
        else:
            for expected in ("mitre_attack", "security_policy", "soar_playbook"):
                if categories is None and expected not in found_cats:
                    gaps.append(f"missing_{expected}_reference")

        return {
            "query": query,
            "results": results,
            "retrieval_gaps": gaps,
        }
