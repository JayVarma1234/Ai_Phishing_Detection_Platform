HIGH_AT = 60
MEDIUM_AT = 30


def level_for(score: int) -> str:
    if score >= HIGH_AT:
        return "HIGH"
    return "MEDIUM" if score >= MEDIUM_AT else "LOW"
