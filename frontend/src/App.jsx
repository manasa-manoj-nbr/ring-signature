import { useState, useEffect } from 'react'

const API_URL = 'http://127.0.0.1:5000/api'

function App() {
  const [voters, setVoters] = useState([])
  const [outsiders, setOutsiders] = useState([])
  const [votesDb, setVotesDb] = useState([])
  const [authorizedRing, setAuthorizedRing] = useState([])

  const [activeIdentity, setActiveIdentity] = useState(null)
  const [voteSelection, setVoteSelection] = useState(null)
  const [cryptoLogs, setCryptoLogs] = useState([])
  const [cryptoSignature, setCryptoSignature] = useState(null)
  const [loading, setLoading] = useState(false)
  const [notification, setNotification] = useState(null) // {type: 'success'|'error', text: ''}

  const handleSelectIdentity = (identity) => {
    setActiveIdentity(identity);
    setCryptoLogs([]);
    setCryptoSignature(null);
  };

  // Step 1 & 2: Fetch predefined users and voting group setup
  useEffect(() => {
    fetch(`${API_URL}/setup-election`, { method: 'POST' })
      .then(() => fetch(`${API_URL}/election-data`))
      .then(res => res.json())
      .then(data => {
        setVoters(data.voters)
        setOutsiders(data.outsiders)
        setVotesDb(data.votes)
        setAuthorizedRing(data.authorized_ring)
      })
      .catch(err => console.error("Initialization Failed:", err))
  }, [])

  const fetchVotes = async () => {
    const res = await fetch(`${API_URL}/election-data`)
    const data = await res.json()
    setVotesDb(data.votes)
  }

  // Step 3: Vote Submission Logic
  const submitVote = async () => {
    if (!activeIdentity || !voteSelection) return
    setLoading(true)
    setNotification(null)
    setCryptoLogs(["Initiating Local Wallet Signing..."])
    setCryptoSignature(null)

    try {
      // --- Simulated Local Crypto Wallet Integration ---
      // We pass the private_key to a local sandbox endpoint to generate the 
      // math-heavy EC signature without exposing it to the official voting endpoint.
      const signRes = await fetch(`${API_URL}/local-wallet/sign`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ 
          vote: voteSelection, 
          private_key: activeIdentity.private_key 
        })
      })
      const signData = await signRes.json()

      if (!signRes.ok) {
        if (signData.process_logs) setCryptoLogs(prev => [...prev, ...signData.process_logs])
        throw new Error("Wallet Sandbox Error: " + signData.error)
      }

      setCryptoLogs(prev => [...prev, ...(signData.process_logs || [])])
      setCryptoSignature(signData.signature)
      setCryptoLogs(prev => [...prev, "Submitting signature to official polling server..."])

      // --- Official Anonymous Vote Submission ---
      const submitRes = await fetch(`${API_URL}/submit-vote`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          vote: voteSelection,
          signature: signData.signature
          // Server already knows the authorized ring keys for this specific election.
        })
      })
      
      const submitData = await submitRes.json()

      if (submitRes.ok) {
        // Step 4: Validate Input Format & Result Display
        setCryptoLogs(prev => [...prev, ...(submitData.process_logs || [])])
        setNotification({ type: 'success', text: submitData.message })
        fetchVotes()
      } else {
        // Invalid Attempt
        setCryptoLogs(prev => [...prev, ...(submitData.process_logs || [])])
        setNotification({ type: 'error', text: submitData.error })
      }
    } catch (err) {
      setCryptoLogs(prev => [...prev, `Error: ${err.toString()}`])
      setNotification({ type: 'error', text: err.toString() })
    } finally {
      setLoading(false)
    }
  }

  const candidates = ['Alice', 'Bob', 'Charlie', 'NOTA']
  const getTally = (cand) => votesDb.filter(v => v.vote_value === cand).length

  return (
    <div className="App" style={{ maxWidth: '900px', margin: '0 auto', paddingTop: '2rem' }}>
      <header style={{ textAlign: 'center', marginBottom: '3rem' }}>
        <h1>Anonymous Target Polling</h1>
        <p className="subtitle">Secure Election Mechanism via True Ring Signatures</p>
      </header>

      <div className="panel" style={{ marginBottom: '2rem' }}>
        <h2 style={{ borderBottom: '1px solid rgba(255,255,255,0.1)', paddingBottom: '0.5rem', marginBottom: '1rem' }}>
          Step 1: Identity / Login Simulation
        </h2>
        <p style={{ color: 'var(--text-dim)', marginBottom: '1rem' }}>
          Select an identity to emulate local execution. <strong>This simulates your computer holding the private key for signing. The Identity is NEVER sent back to the server.</strong>
        </p>

        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(200px, 1fr))', gap: '1rem' }}>
          {voters.map(v => (
            <div 
              key={v.id} 
              className={`user-card ${activeIdentity?.id === v.id ? 'selected' : ''}`}
              onClick={() => handleSelectIdentity(v)}
            >
              <div className="user-name">👤 {v.name}</div>
            </div>
          ))}
          
          {outsiders.map(o => (
            <div 
              key={o.id} 
              className={`user-card ${activeIdentity?.id === o.id ? 'selected' : ''}`}
              onClick={() => handleSelectIdentity(o)}
              style={{ borderColor: 'var(--verify-color)' }}
            >
              <div className="user-name" style={{ color: '#ef4444' }}>🥷 {o.name}</div>
              <div className="key-snippet" style={{ color: '#ef4444' }}>(Unauthorized Keypair)</div>
            </div>
          ))}
        </div>

        {activeIdentity && (
          <div className="crypto-details" style={{ marginTop: '1.5rem', padding: '1.5rem', background: 'rgba(0,0,0,0.3)', borderRadius: '8px', border: '1px solid rgba(255,255,255,0.1)' }}>
            <h3 style={{ marginBottom: '1rem', color: '#94a3b8', fontSize: '1.1rem' }}>Cryptographic Keys for {activeIdentity.name}</h3>
            <p style={{ fontSize: '0.9rem', color: '#94a3b8', marginBottom: '1rem', lineHeight: '1.5' }}>
              We use <b>1024-bit RSA</b> (the RST01 algorithm).<br/>
              The keys include modulus N, public exponent e, and private exponent d.
            </p>
            <div style={{ marginBottom: '1rem' }}>
              <span style={{ fontSize: '0.8rem', color: '#ef4444', textTransform: 'uppercase', fontWeight: 'bold' }}>Private Key "d" (Hex):</span>
              <div style={{ fontSize: '0.85rem', fontFamily: 'monospace', wordBreak: 'break-all', background: '#0f172a', padding: '0.75rem', borderRadius: '4px', color: '#cbd5e1', marginTop: '0.25rem' }}>
                {activeIdentity.private_key}
              </div>
            </div>
            <div>
              <span style={{ fontSize: '0.8rem', color: '#10b981', textTransform: 'uppercase', fontWeight: 'bold' }}>Public Key Modulus "N" (Hex):</span>
              <div style={{ fontSize: '0.85rem', fontFamily: 'monospace', wordBreak: 'break-all', background: '#0f172a', padding: '0.75rem', borderRadius: '4px', color: '#cbd5e1', marginTop: '0.25rem' }}>
                {activeIdentity.public_key.n || activeIdentity.public_key}
              </div>
            </div>
          </div>
        )}
      </div>

      <div className="dashboard" style={{ gridTemplateColumns: '1.5fr 1fr' }}>
        <div className="panel" style={{ border: '2px solid rgba(64, 112, 244, 0.4)' }}>
          <h2 style={{ color: '#4070f4' }}>Polling Booth: Select a Candidate</h2>
          
          <div style={{ display: 'flex', gap: '1rem', marginTop: '2rem', marginBottom: '2rem', flexWrap: 'wrap' }}>
            {candidates.map(cand => (
              <button 
                key={cand}
                style={{ background: voteSelection === cand ? '#10b981' : '#1e293b', flex: 1, minWidth: '120px' }}
                onClick={() => setVoteSelection(cand)}
              >
                {cand === 'NOTA' ? 'None of the Above' : `Vote ${cand}`}
              </button>
            ))}
          </div>

          <button 
            onClick={submitVote} 
            disabled={!activeIdentity || !voteSelection || loading}
            style={{ padding: '1rem', background: 'linear-gradient(135deg, #8b5cf6, #d946ef)' }}
          >
            {loading ? 'Processing Cryptography...' : 'Cryptographically Sign & Cast Anonymous Vote'}
          </button>

          {notification && (
            <div className={`result ${notification.type}`} style={{ display: 'block', marginTop: '1.5rem', animation: 'popIn 0.3s' }}>
              {notification.type === 'error' ? '🚫 ' : '✅ '}{notification.text}
            </div>
          )}
        </div>

        <div className="panel" style={{ display: 'flex', flexDirection: 'column' }}>
          <h2>Live Poll Tally</h2>
          <div style={{ flex: 1, display: 'grid', gridTemplateColumns: 'repeat(2, 1fr)', gap: '2rem', alignItems: 'center' }}>
            {candidates.map((cand, idx) => (
              <div key={cand} style={{ textAlign: 'center' }}>
                <div style={{ fontSize: '3rem', fontWeight: '800', color: idx % 2 === 0 ? '#10b981' : '#3b82f6', lineHeight: '1' }}>{getTally(cand)}</div>
                <div style={{ color: 'var(--text-dim)', fontSize: '0.9rem', textTransform: 'uppercase', letterSpacing: '1px', marginTop: '0.5rem' }}>{cand}</div>
              </div>
            ))}
          </div>
          <div style={{ textAlign: 'center', marginTop: '2rem', fontSize: '0.9rem', color: '#64748b' }}>
            Verified Anonymous Signatures Stored: <b style={{ color: 'white' }}>{votesDb.length}</b>
          </div>
        </div>
      </div>

      <div className="panel" style={{ border: '1px solid rgba(255,255,255,0.1)', marginBottom: '2rem' }}>
        <h2 style={{ borderBottom: '1px solid rgba(255,255,255,0.1)', paddingBottom: '0.5rem', marginBottom: '1rem' }}>
          Cryptographic Process Viewer
        </h2>
        <p style={{ color: 'var(--text-dim)', marginBottom: '1.5rem' }}>
          Watch the ring signature generation and validation process in real-time.
        </p>
        
        <div style={{ display: 'flex', gap: '2rem', flexWrap: 'wrap' }}>
          <div style={{ flex: 1, minWidth: '300px' }}>
            <h3 style={{ fontSize: '1rem', color: '#94a3b8', borderBottom: '1px solid #334155', paddingBottom: '0.5rem', marginBottom: '1rem' }}>Process Logs</h3>
            <ul style={{ listStyleType: 'none', padding: 0, margin: 0, fontSize: '0.85rem', color: '#cbd5e1', fontFamily: 'monospace' }}>
              {cryptoLogs.length === 0 && <li style={{ color: '#64748b' }}>Awaiting signature generation...</li>}
              {cryptoLogs.map((log, idx) => (
                <li key={idx} style={{ marginBottom: '0.5rem', display: 'flex' }}>
                  <span style={{ color: '#3b82f6', marginRight: '0.5rem' }}>{'>'}</span>
                  <span>{log}</span>
                </li>
              ))}
            </ul>
          </div>
          
          <div style={{ flex: 1, minWidth: '300px' }}>
            <h3 style={{ fontSize: '1rem', color: '#94a3b8', borderBottom: '1px solid #334155', paddingBottom: '0.5rem', marginBottom: '1rem' }}>Ring Signature Payload</h3>
            {cryptoSignature ? (
              <div style={{ background: '#0f172a', padding: '1rem', borderRadius: '8px', fontSize: '0.75rem', overflowX: 'auto', fontFamily: 'monospace', color: '#cbd5e1' }}>
                <div style={{ color: '#eab308', marginBottom: '0.5rem', whiteSpace: 'pre-wrap' }}>
                  // The signature mathematically verifies against the ring of public keys, {'\n'}// but does not reveal WHICH private key generated it.
                </div>
                <div><span style={{ color: '#ec4899' }}>v</span>: {cryptoSignature.v?.substring(0, 32)}...</div>
                <div style={{ marginTop: '0.5rem' }}><span style={{ color: '#ec4899' }}>x_values</span>: [</div>
                {cryptoSignature.x && cryptoSignature.x.map((xval, idx) => (
                  <div key={idx} style={{ paddingLeft: '1rem' }}>{idx}: {xval.substring(0, 32)}...</div>
                ))}
                <div>]</div>
              </div>
            ) : (
              <div style={{ color: '#64748b', fontSize: '0.85rem', fontFamily: 'monospace', padding: '1rem', background: '#0f172a', borderRadius: '8px' }}>
                No signature payload recorded yet.
              </div>
            )}
          </div>
        </div>
      </div>

    </div>
  )
}

export default App
