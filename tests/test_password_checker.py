from password_checker import calculate_entropy, check_strength


def test_entropy_increases_with_complexity():
    low = calculate_entropy('aaaaaaaa')
    high = calculate_entropy('Aa1!Aa1!Aa1!')
    assert high > low


def test_common_password_is_very_weak():
    result = check_strength('password')
    assert result['level'] == 'Very Weak'
    assert result['score'] == 0


def test_strong_password_level():
    result = check_strength('Abcdef12345!')
    assert result['level'] in {'Medium', 'Strong'}
    assert result['entropy'] > 0
