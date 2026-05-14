import math
import string

common_passwords = ["123456", "password", "admin", "qwerty", "111111"]


def calculate_entropy(password):
    charset = 0

    if any(c.islower() for c in password):
        charset += 26

    if any(c.isupper() for c in password):
        charset += 26

    if any(c.isdigit() for c in password):
        charset += 10

    if any(c in string.punctuation for c in password):
        charset += len(string.punctuation)

    if charset == 0:
        return 0

    entropy = len(password) * math.log2(charset)
    return round(entropy, 2)


def check_strength(password):
    score = 0
    suggestions = []

    if password.lower() in common_passwords:
        return {
            "score": 0,
            "level": "Very Weak",
            "suggestions": [
                "This is a commonly used password. Do NOT use it."
            ],
            "entropy": 0,
        }

    if len(password) >= 12:
        score += 30
    elif len(password) >= 8:
        score += 20
    else:
        suggestions.append("Use at least 8-12 characters")

    if any(c.isupper() for c in password):
        score += 15
    else:
        suggestions.append("Add uppercase letters")

    if any(c.islower() for c in password):
        score += 15
    else:
        suggestions.append("Add lowercase letters")

    if any(c.isdigit() for c in password):
        score += 20
    else:
        suggestions.append("Add numbers")

    if any(c in string.punctuation for c in password):
        score += 20
    else:
        suggestions.append("Add special characters")

    entropy = calculate_entropy(password)

    if score < 40:
        level = "Weak"
    elif score < 70:
        level = "Medium"
    else:
        level = "Strong"

    return {
        "score": score,
        "level": level,
        "suggestions": suggestions,
        "entropy": entropy,
    }
