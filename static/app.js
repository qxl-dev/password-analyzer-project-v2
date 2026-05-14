const { useEffect, useMemo, useRef, useState } = React;

function App() {
    const [view, setView] = useState('analyzer');
    const [authMode, setAuthMode] = useState('login');
    const [username, setUsername] = useState('');
    const [authPassword, setAuthPassword] = useState('');
    const [user, setUser] = useState(null);
    const [authError, setAuthError] = useState('');

    const [password, setPassword] = useState('');
    const [showPassword, setShowPassword] = useState(false);
    const [loading, setLoading] = useState(false);
    const [error, setError] = useState('');
    const [result, setResult] = useState(null);
    const [genLength, setGenLength] = useState(16);
    const [genSymbols, setGenSymbols] = useState(true);

    const [history, setHistory] = useState([]);
    const [dashboard, setDashboard] = useState(null);

    const requestRef = useRef(0);

    const checklist = useMemo(() => {
        return [
            { key: 'length', label: 'At least 12 characters', pass: password.length >= 12 },
            { key: 'upper', label: 'Contains uppercase letter', pass: /[A-Z]/.test(password) },
            { key: 'lower', label: 'Contains lowercase letter', pass: /[a-z]/.test(password) },
            { key: 'number', label: 'Contains number', pass: /\d/.test(password) },
            { key: 'symbol', label: 'Contains symbol', pass: /[^A-Za-z0-9]/.test(password) },
            { key: 'repeat', label: 'No 3+ repeated chars in a row', pass: !/(.)\1\1/.test(password) }
        ];
    }, [password]);

    const passedRules = checklist.filter((item) => item.pass).length;

    const scoreColorClass = useMemo(() => {
        if (!result) return 'meter-fill weak';
        const level = result.strength.level || '';
        if (level.toLowerCase() === 'strong') return 'meter-fill strong';
        if (level.toLowerCase() === 'medium') return 'meter-fill medium';
        return 'meter-fill weak';
    }, [result]);

    async function api(path, options = {}) {
        const response = await fetch(path, {
            credentials: 'same-origin',
            headers: { 'Content-Type': 'application/json', ...(options.headers || {}) },
            ...options,
        });
        const data = await response.json().catch(() => ({}));
        if (!response.ok) {
            throw new Error(data.error || 'Request failed.');
        }
        return data;
    }

    async function bootstrapAuth() {
        try {
            const data = await api('/api/me', { method: 'GET' });
            if (data.authenticated) {
                setUser(data.user);
            }
        } catch (_err) {
            // ignore
        }
    }

    async function loadHistoryAndDashboard() {
        if (!user) return;
        try {
            const [historyRes, dashboardRes] = await Promise.all([
                api('/api/history', { method: 'GET' }),
                api('/api/dashboard', { method: 'GET' }),
            ]);
            setHistory(historyRes.history || []);
            setDashboard(dashboardRes);
        } catch (err) {
            setError(err.message);
        }
    }

    useEffect(() => {
        bootstrapAuth();
    }, []);

    useEffect(() => {
        loadHistoryAndDashboard();
    }, [user]);

    useEffect(() => {
        const trimmed = password.trim();
        if (!trimmed) {
            setResult(null);
            setError('');
            setLoading(false);
            return;
        }

        const timeoutId = setTimeout(() => {
            analyzePassword(password);
        }, 450);

        return () => clearTimeout(timeoutId);
    }, [password]);

    async function handleAuthSubmit(e) {
        e.preventDefault();
        setAuthError('');

        try {
            const path = authMode === 'login' ? '/api/login' : '/api/signup';
            await api(path, {
                method: 'POST',
                body: JSON.stringify({ username, password: authPassword }),
            });

            if (authMode === 'signup') {
                setAuthMode('login');
                setAuthPassword('');
                setAuthError('Account created. Now log in.');
                return;
            }

            const me = await api('/api/me', { method: 'GET' });
            setUser(me.user);
            setAuthPassword('');
            setView('analyzer');
        } catch (err) {
            setAuthError(err.message);
        }
    }

    async function handleLogout() {
        await api('/api/logout', { method: 'POST' });
        setUser(null);
        setHistory([]);
        setDashboard(null);
    }

    async function analyzePassword(passwordValue) {
        const currentRequestId = ++requestRef.current;
        setLoading(true);
        setError('');

        try {
            const data = await api('/api/analyze', {
                method: 'POST',
                body: JSON.stringify({ password: passwordValue }),
            });

            if (currentRequestId === requestRef.current) {
                setResult(data);
                if (user) {
                    loadHistoryAndDashboard();
                }
            }
        } catch (err) {
            if (currentRequestId === requestRef.current) {
                setResult(null);
                setError(err.message);
            }
        } finally {
            if (currentRequestId === requestRef.current) {
                setLoading(false);
            }
        }
    }

    function generatePassword() {
        const lettersUpper = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
        const lettersLower = 'abcdefghijklmnopqrstuvwxyz';
        const numbers = '0123456789';
        const symbols = '!@#$%^&*()_+-=[]{}|;:,.<>?';
        const pool = lettersUpper + lettersLower + numbers + (genSymbols ? symbols : '');

        let generated = '';
        const randomValues = new Uint32Array(genLength);
        window.crypto.getRandomValues(randomValues);
        for (let i = 0; i < genLength; i += 1) {
            const randomIndex = randomValues[i] % pool.length;
            generated += pool[randomIndex];
        }

        setPassword(generated);
        setShowPassword(true);
    }

    function handleAnalyzeSubmit(e) {
        e.preventDefault();
        if (!password.trim()) {
            setError('Enter a password to analyze.');
            return;
        }
        analyzePassword(password);
    }

    function formatUtc(iso) {
        const dt = new Date(iso);
        if (Number.isNaN(dt.getTime())) return iso;
        return dt.toLocaleString();
    }

    return (
        <main className="page-shell">
            <div className="noise"></div>
            <section className="panel wide">
                <div className="topbar">
                    <div>
                        <p className="kicker">Security Toolkit v2</p>
                        <h1>Password Analyzer</h1>
                    </div>
                    <div className="session-box">
                        {user ? (
                            <>
                                <span>Signed in as <strong>{user.username}</strong></span>
                                <button type="button" className="toggle-btn" onClick={handleLogout}>Logout</button>
                            </>
                        ) : (
                            <button type="button" className="toggle-btn" onClick={() => setView('auth')}>Login / Signup</button>
                        )}
                    </div>
                </div>

                <div className="tabs">
                    <button className={view === 'analyzer' ? 'tab active' : 'tab'} onClick={() => setView('analyzer')}>Analyzer</button>
                    <button className={view === 'dashboard' ? 'tab active' : 'tab'} onClick={() => setView('dashboard')} disabled={!user}>Dashboard</button>
                    <button className={view === 'history' ? 'tab active' : 'tab'} onClick={() => setView('history')} disabled={!user}>History</button>
                    <button className={view === 'auth' ? 'tab active' : 'tab'} onClick={() => setView('auth')}>Auth</button>
                </div>

                {view === 'auth' && (
                    <section className="auth-card">
                        <h3>{authMode === 'login' ? 'Login' : 'Create Account'}</h3>
                        <form className="analyzer-form" onSubmit={handleAuthSubmit}>
                            <input value={username} onChange={(e) => setUsername(e.target.value)} placeholder="Username" required />
                            <input type="password" value={authPassword} onChange={(e) => setAuthPassword(e.target.value)} placeholder="Password (min 8 chars)" required />
                            <button className="analyze-btn" type="submit">{authMode === 'login' ? 'Login' : 'Sign Up'}</button>
                        </form>
                        <button type="button" className="link-btn" onClick={() => setAuthMode(authMode === 'login' ? 'signup' : 'login')}>
                            {authMode === 'login' ? 'Need an account? Sign up' : 'Already have an account? Login'}
                        </button>
                        {authError && <p className="error">{authError}</p>}
                    </section>
                )}

                {view === 'analyzer' && (
                    <>
                        <p className="subtitle">Check strength, entropy, breach risk, crack-time models, and save audits to your account.</p>

                        <form className="analyzer-form" onSubmit={handleAnalyzeSubmit}>
                            <div className="input-row">
                                <input
                                    type={showPassword ? 'text' : 'password'}
                                    value={password}
                                    onChange={(e) => setPassword(e.target.value)}
                                    placeholder="Type a password"
                                    aria-label="Password input"
                                />
                                <button
                                    type="button"
                                    className="toggle-btn"
                                    onClick={() => setShowPassword(!showPassword)}
                                >
                                    {showPassword ? 'Hide' : 'Show'}
                                </button>
                            </div>
                            <button className="analyze-btn" type="submit" disabled={loading}>
                                {loading ? 'Analyzing...' : 'Analyze Now'}
                            </button>
                        </form>

                        <section className="generator-card">
                            <div className="generator-head">
                                <h3>Generate Strong Password</h3>
                                <button type="button" className="generate-btn" onClick={generatePassword}>Generate</button>
                            </div>
                            <div className="generator-controls">
                                <label>
                                    Length: <strong>{genLength}</strong>
                                </label>
                                <input
                                    type="range"
                                    min="12"
                                    max="32"
                                    value={genLength}
                                    onChange={(e) => setGenLength(Number(e.target.value))}
                                />
                                <label className="checkbox-row">
                                    <input
                                        type="checkbox"
                                        checked={genSymbols}
                                        onChange={(e) => setGenSymbols(e.target.checked)}
                                    />
                                    Include symbols
                                </label>
                            </div>
                        </section>

                        <section className="checklist-card">
                            <div className="checklist-head">
                                <h3>Live Rules Checklist</h3>
                                <span className="rules-score">{passedRules}/{checklist.length}</span>
                            </div>
                            <ul className="rules-list">
                                {checklist.map((item) => (
                                    <li key={item.key} className={item.pass ? 'pass' : 'fail'}>
                                        <span className="dot">{item.pass ? 'OK' : 'NO'}</span>
                                        {item.label}
                                    </li>
                                ))}
                            </ul>
                        </section>

                        <p className="helper-text">Realtime mode is on. Analysis refreshes automatically after you stop typing.</p>
                        {!user && <p className="helper-text">Tip: Login to save analysis history and view trends.</p>}

                        {error && <p className="error">{error}</p>}

                        {result && (
                            <section className="result-card">
                                <div className="result-top">
                                    <h2>{result.strength.level}</h2>
                                    <span className="score-pill">{result.strength.score}/100</span>
                                </div>

                                <div className="meter">
                                    <div
                                        className={scoreColorClass}
                                        style={{ width: `${result.strength.score}%` }}
                                    ></div>
                                </div>

                                <div className="stats-grid">
                                    <article>
                                        <p className="label">Entropy</p>
                                        <p className="value">{result.strength.entropy} bits</p>
                                    </article>
                                    <article>
                                        <p className="label">Breach Status</p>
                                        <p className="value">{result.breach}</p>
                                    </article>
                                </div>

                                <div className="crack-grid">
                                    <article><p className="label">Online Throttled</p><p className="value">{result.crack_time.online_throttled}</p></article>
                                    <article><p className="label">Online Unthrottled</p><p className="value">{result.crack_time.online_unthrottled}</p></article>
                                    <article><p className="label">Offline Slow Hash</p><p className="value">{result.crack_time.offline_slow_hash}</p></article>
                                    <article><p className="label">Offline Fast Hash</p><p className="value">{result.crack_time.offline_fast_hash}</p></article>
                                </div>

                                <div className="suggestions">
                                    <h3>Suggestions</h3>
                                    {result.strength.suggestions && result.strength.suggestions.length > 0 ? (
                                        <ul>
                                            {result.strength.suggestions.map((item, idx) => (
                                                <li key={idx}>{item}</li>
                                            ))}
                                        </ul>
                                    ) : (
                                        <p className="success">No suggestions needed. This password looks strong.</p>
                                    )}
                                </div>
                            </section>
                        )}
                    </>
                )}

                {view === 'dashboard' && user && (
                    <section className="result-card">
                        <h3>Dashboard Trends</h3>
                        {!dashboard ? <p>Loading dashboard...</p> : (
                            <>
                                <div className="stats-grid">
                                    <article><p className="label">Total Analyses</p><p className="value">{dashboard.summary.total_analyses}</p></article>
                                    <article><p className="label">Average Score</p><p className="value">{dashboard.summary.average_score}</p></article>
                                    <article><p className="label">Weak + Very Weak</p><p className="value">{dashboard.summary.weak_or_very_weak}</p></article>
                                </div>
                                <div className="trend-list">
                                    {(dashboard.trend || []).length === 0 ? <p>No trend data yet.</p> : dashboard.trend.map((t) => (
                                        <div key={t.day} className="trend-item">
                                            <span>{t.day}</span>
                                            <span>Avg score: {t.avg_score}</span>
                                            <span>Checks: {t.count}</span>
                                        </div>
                                    ))}
                                </div>
                            </>
                        )}
                    </section>
                )}

                {view === 'history' && user && (
                    <section className="result-card">
                        <h3>Saved Analysis History</h3>
                        {history.length === 0 ? <p>No saved checks yet. Analyze a password while logged in.</p> : (
                            <div className="history-list">
                                {history.map((item) => (
                                    <article key={item.id} className="history-item">
                                        <div className="result-top">
                                            <p className="value">{item.level} ({item.score}/100)</p>
                                            <p className="label">{formatUtc(item.created_at)}</p>
                                        </div>
                                        <p className="label">Length: {item.password_length} | Entropy: {item.entropy}</p>
                                        <p className="label">Breach: {item.breach}</p>
                                        <p className="label">Crack (fast hash): {item.crack_time.offline_fast_hash}</p>
                                    </article>
                                ))}
                            </div>
                        )}
                    </section>
                )}
            </section>
        </main>
    );
}

ReactDOM.createRoot(document.getElementById('root')).render(<App />);
