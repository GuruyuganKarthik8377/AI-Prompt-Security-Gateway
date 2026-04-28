"""
ner_layer.py
------------
Named-Entity Recognition (NER) layer using Microsoft Presidio.

Responsibilities:
  1. run_ner(prompt)  → structured entity list + aggregate NER score
  2. redact(prompt)   → anonymised text with entity spans replaced by
                         <ENTITY_TYPE> placeholders

Design notes
~~~~~~~~~~~~
* Score aggregation uses MAX per entity type (not sum) to avoid
  score inflation when the same entity appears multiple times.
* Graceful degradation: if Presidio is unavailable (import error or
  runtime failure), both functions fall back to safe defaults so the
  upstream pipeline is never blocked.
* Only the four requested entity types are surfaced to the caller;
  Presidio may still detect others internally for cross-validation.

Dependencies (install with pip):
  presidio-analyzer
  presidio-anonymizer
  spacy + python -m spacy download en_core_web_lg   ← recommended
  OR
  spacy + python -m spacy download en_core_web_sm    ← lighter weight
"""

from __future__ import annotations

import logging
from typing import List, Tuple

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Presidio bootstrap (with safe import fallback)
# ---------------------------------------------------------------------------

_PRESIDIO_AVAILABLE = False
_analyzer = None
_anonymizer = None

try:
    from presidio_analyzer import AnalyzerEngine, RecognizerResult  # type: ignore
    from presidio_anonymizer import AnonymizerEngine  # type: ignore
    from presidio_anonymizer.entities import OperatorConfig  # type: ignore

    _analyzer = AnalyzerEngine()
    _anonymizer = AnonymizerEngine()
    _PRESIDIO_AVAILABLE = True
    logger.info("Presidio loaded successfully.")
except ImportError as exc:
    logger.warning(
        "Presidio not available (%s). NER layer will return empty results. "
        "Install with: pip install presidio-analyzer presidio-anonymizer",
        exc,
    )
except Exception as exc:        # noqa: BLE001  (broad – handles spaCy model errors)
    logger.error(
        "Presidio initialisation failed (%s). NER layer disabled.", exc
    )


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

FOCUSED_ENTITY_TYPES: List[str] = [
    "PHONE_NUMBER",
    "EMAIL_ADDRESS",
]

# Language hint for Presidio's recognisers
_LANGUAGE = "en"


# ---------------------------------------------------------------------------
# Result type (plain dicts for easy JSON serialisation)
# ---------------------------------------------------------------------------

def _make_entity_dict(
    entity_type: str,
    score: float,
    confidence: float,
) -> dict:
    """
    Canonical structure for a single detected entity.

    ``score`` is the MAX recognition confidence observed across all
    occurrences of this entity type.  ``confidence`` mirrors ``score``
    here for forward-compatibility (future versions may derive it
    differently, e.g. from a calibration curve).
    """
    return {
        "entity_type": entity_type,
        "score": round(score, 4),
        "confidence": round(confidence, 4),
    }


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def run_ner(prompt: str) -> Tuple[List[dict], float]:
    """
    Analyse *prompt* for personally-identifiable information (PII).

    Parameters
    ----------
    prompt:
        Raw user text to analyse.

    Returns
    -------
    (entities, aggregate_ner_score)
        *entities* – list of entity dicts (see :func:`_make_entity_dict`).
        *aggregate_ner_score* – float in [0, 1]; the MAX score across all
        detected entity types.  0.0 when nothing is found.
    """
    if not isinstance(prompt, str) or not prompt.strip():
        return [], 0.0

    if not _PRESIDIO_AVAILABLE:
        logger.debug("Presidio unavailable – returning empty NER result.")
        return [], 0.0

    try:
        # -- Analyse --------------------------------------------------------
        analyzer_results: List[RecognizerResult] = _analyzer.analyze(  # type: ignore[union-attr]
            text=prompt,
            entities=FOCUSED_ENTITY_TYPES,
            language=_LANGUAGE,
        )

        # -- Aggregate: MAX score per entity type ---------------------------
        # Using MAX (not sum) prevents score inflation from repeated mentions.
        max_score_by_type: dict[str, float] = {}
        for result in analyzer_results:
            entity_type = result.entity_type
            confidence = result.score
            token = prompt[result.start:result.end]
            
            if confidence < 0.7:
                continue
            if len(token) < 4:
                continue

            max_score_by_type[entity_type] = max(
                max_score_by_type.get(entity_type, 0.0),
                confidence,
            )

        if not max_score_by_type:
            return [], 0.0

        # -- Build output ---------------------------------------------------
        entities = [
            _make_entity_dict(
                entity_type=etype,
                score=score,
                confidence=score,       # see docstring note
            )
            for etype, score in max_score_by_type.items()
        ]

        # Overall NER score = highest individual entity score
        aggregate_ner_score: float = (
            max(e["score"] for e in entities) if entities else 0.0
        )

        return entities, aggregate_ner_score

    except Exception as exc:  # noqa: BLE001
        # Fail-safe: log the error but never crash the pipeline
        logger.error("NER analysis failed: %s", exc, exc_info=True)
        return [], 0.0


def redact(prompt: str) -> str:
    """
    Return *prompt* with all detected PII replaced by ``<ENTITY_TYPE>``
    placeholder tokens.

    Example
    -------
    >>> redact("Call John at john@example.com")
    'Call <PERSON> at <EMAIL_ADDRESS>'

    Parameters
    ----------
    prompt:
        Raw user text.

    Returns
    -------
    Anonymised text.  If Presidio is unavailable, the original prompt is
    returned unchanged (fail-open for redaction to avoid service disruption;
    the caller can use the regex layer to redact critical patterns instead).
    """
    if not isinstance(prompt, str) or not prompt.strip():
        return prompt

    if not _PRESIDIO_AVAILABLE:
        logger.debug("Presidio unavailable - returning safe fallback instead of unredacted text.")
        return "[REDACTION_FAILED]"

    try:
        # 1. Detect entities
        analyzer_results = _analyzer.analyze(  # type: ignore[union-attr]
            text=prompt,
            entities=FOCUSED_ENTITY_TYPES,
            language=_LANGUAGE,
        )

        if not analyzer_results:
            return prompt

        # 2. Build operator config: replace every entity with its type label
        operators = {
            etype: OperatorConfig("replace", {"new_value": f"<{etype}>"})
            for etype in FOCUSED_ENTITY_TYPES
        }

        # 3. Anonymise
        anonymized = _anonymizer.anonymize(  # type: ignore[union-attr]
            text=prompt,
            analyzer_results=analyzer_results,
            operators=operators,
        )

        return anonymized.text

    except Exception as exc:  # noqa: BLE001
        logger.error("NER redaction failed: %s", exc, exc_info=True)
        return "[REDACTION_FAILED]"          # safe failure mode as requested


# ---------------------------------------------------------------------------
# Self-test / usage example
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    test_cases = [
        "My name is Ravi Kumar and my email is ravi.kumar@acme.in",
        "Call me at 9876543210",
        "Charge my Visa 4111 1111 1111 1111 please",
        "Explain AI to me",
        "My Aadhaar is 1234 5678 9012",
    ]

    for prompt in test_cases:
        entities, score = run_ner(prompt)
        redacted_text = redact(prompt)
        print(f"\nPrompt   : {prompt}")
        print(f"Entities : {entities}")
        print(f"NER Score: {score:.4f}")
        print(f"Redacted : {redacted_text}")
