COMMON_WEAK_PASSWORDS = {
    "password", "password123", "12345678",
    "123456789", "qwerty123", "admin123",
    "letmein", "welcome123", "iloveyou",
}


def assess_password_strength(password):
    if not isinstance(password, str):
        return {"status": "INVALID_INPUT"}

    if not password:
        return {"status": "INVALID_INPUT"}

    length = len(password)
    categories = {
        "lowercase": any(c.islower() for c in password),
        "uppercase": any(c.isupper() for c in password),
        "digits": any(c.isdigit() for c in password),
        "symbols": any(not c.isalnum() for c in password),
    }

    findings = []
    recommendations = []

    if password.lower() in COMMON_WEAK_PASSWORDS:
        findings.append("COMMON_PASSWORD")
        recommendations.append("Avoid commonly used passwords.")

    if length < 8:
        findings.append("TOO_SHORT")
        recommendations.append("Use at least 12 characters.")

    if length < 12:
        recommendations.append("Consider a longer passphrase.")

    if len(set(password)) == 1:
        findings.append("REPEATED_CHARACTER")
        recommendations.append("Avoid repeating one character.")

    sequences = (
        "abcdefghijklmnopqrstuvwxyz",
        "0123456789",
    )

    lowered = password.lower()

    if any(
        sequence[index:index + 4] in lowered
        for sequence in sequences
        for index in range(len(sequence) - 3)
    ):
        findings.append("SEQUENTIAL_PATTERN")
        recommendations.append("Avoid predictable character sequences.")

    category_count = sum(categories.values())

    if category_count < 3:
        findings.append("LOW_CHARACTER_DIVERSITY")
        recommendations.append(
            "Consider combining different character types."
        )

    score = 100

    deductions = {
        "COMMON_PASSWORD": 50,
        "TOO_SHORT": 30,
        "REPEATED_CHARACTER": 25,
        "SEQUENTIAL_PATTERN": 20,
        "LOW_CHARACTER_DIVERSITY": 15,
    }

    for finding in set(findings):
        score -= deductions[finding]

    score = max(0, score)

    if "REPEATED_CHARACTER" in findings:
        rating = "WEAK"
    elif score >= 80 and length >= 12:
        rating = "STRONG"
    elif score >= 50:
        rating = "MODERATE"
    else:
        rating = "WEAK"

    return {
        "status": "ASSESSED",
        "rating": rating,
        "score": score,
        "length": length,
        "character_categories": categories,
        "findings": sorted(set(findings)),
        "recommendations": sorted(set(recommendations)),
        "password_disclosed": False,
    }
