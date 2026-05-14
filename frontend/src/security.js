export function buildChecklist(password) {
  return [
    { key: 'length', label: 'At least 12 characters', pass: password.length >= 12 },
    { key: 'upper', label: 'Contains uppercase letter', pass: /[A-Z]/.test(password) },
    { key: 'lower', label: 'Contains lowercase letter', pass: /[a-z]/.test(password) },
    { key: 'number', label: 'Contains number', pass: /\d/.test(password) },
    { key: 'symbol', label: 'Contains symbol', pass: /[^A-Za-z0-9]/.test(password) },
    { key: 'repeat', label: 'No 3+ repeated chars in a row', pass: !/(.)\1\1/.test(password) },
  ];
}

export function generateSecurePassword(length, includeSymbols = true) {
  const lettersUpper = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
  const lettersLower = 'abcdefghijklmnopqrstuvwxyz';
  const numbers = '0123456789';
  const symbols = '!@#$%^&*()_+-=[]{}|;:,.<>?';
  const pool = lettersUpper + lettersLower + numbers + (includeSymbols ? symbols : '');

  const randomValues = new Uint32Array(length);
  crypto.getRandomValues(randomValues);

  let generated = '';
  for (let i = 0; i < length; i += 1) {
    generated += pool[randomValues[i] % pool.length];
  }
  return generated;
}
