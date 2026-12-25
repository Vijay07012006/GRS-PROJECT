import {apiFetch} from '../../lib/session';
import React, { useState } from 'react';
import { Link,useNavigate } from 'react-router-dom';

const AdminLogin = () => {
  const navigate = useNavigate();

  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [showPass, setShowPass] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [mfa,setMfa]=useState(null),[code,setCode]=useState('');

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');

    if (!email.trim() || !password) {
      setError('Please enter both email and password.');
      return;
    }

    setLoading(true);

    try {
      const apiBase = "";
      const res = await apiFetch(`${apiBase}/api/admin/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: email.trim(), password })
      });

      const json = await res.json();
      if (res.ok) {
        if(json.mfaRequired===true){setMfa(json);setPassword('');setCode('');}
        else navigate(json.workflowEnabled?'/workflow':'/admin-dashboard');
      } else {
        setError(json.msg || 'Invalid email ya password.');
      }
    } catch {
      setError('Server se connect nahi ho pa raha. Dobara try karein.');
    } finally {
      setLoading(false);
    }
  };

  const confirmMfa=async e=>{e.preventDefault();if(!mfa||!/^\d{6}$/.test(code)||loading)return;setLoading(true);setError('');const entered=code;setCode('');try{const res=await apiFetch('/api/v2/mfa/confirm',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({challenge:mfa.challenge,code:entered})});const json=await res.json().catch(()=>null);if(res.ok&&json?.workflowEnabled===true){setMfa(null);navigate('/workflow',{replace:true});}else setError(json?.msg||'Verification could not be confirmed. Restart sign-in if the challenge expired.');}catch{setError('Verification could not be confirmed. Restart sign-in if needed.');}finally{setLoading(false);}};
  const restartMfa=()=>{setMfa(null);setCode('');setPassword('');setError('');};

  return (
    <div className="login-screen">
      <style>{`
        .login-screen {
          display: flex;
          align-items: center;
          justify-content: center;
          min-height: 100vh;
          background: #f0f2f5;
          font-family: 'Segoe UI', sans-serif;
        }

        .login-box {
          background: white;
          padding: 30px;
          border-radius: 12px;
          box-shadow: 0 4px 12px rgba(0,0,0,0.1);
          width: 100%;
          max-width: 380px;
        }

        .login-box h2 {
          margin-bottom: 10px;
          text-align: center;
        }

        .login-box p {
          font-size: 14px;
          text-align: center;
          margin-bottom: 20px;
          color: #666;
        }

        .input-container {
          margin-bottom: 15px;
        }

        .input-container label {
          font-size: 13px;
          font-weight: 600;
        }

        .input-container input {
          width: 100%;
          padding: 10px;
          border-radius: 8px;
          border: 1px solid #ddd;
          margin-top: 5px;
        }

        .input-container input:focus {
          border-color: #007bff;
          outline: none;
        }

        .error-banner {
          background: #ffebe6;
          color: red;
          padding: 10px;
          border-radius: 6px;
          margin-bottom: 10px;
          text-align: center;
        }

        .submit-btn {
          width: 100%;
          padding: 12px;
          background: #007bff;
          color: white;
          border: none;
          border-radius: 8px;
          font-weight: bold;
          cursor: pointer;
          margin-top: 10px;
        }

        .submit-btn:hover {
          background: #0056b3;
        }

        .toggle-btn {
          margin-top: 5px;
          background: none;
          border: none;
          color: #007bff;
          cursor: pointer;
          font-size: 12px;
        }
      `}</style>

      <div className="login-box">
        <h2>{mfa?mfa.enrollmentRequired?'Set up multifactor sign-in':'Verify authenticator code':'Admin Portal'}</h2>
        <p>{mfa?'Your password was accepted. Complete the second factor before entering the workspace.':'Login to manage your dashboard'}</p>

        {mfa?<form onSubmit={confirmMfa}>
          {error&&<div className="error-banner" role="alert">{error}</div>}
          {mfa.enrollmentRequired&&<div className="input-container"><label>Private authenticator setup key</label><input readOnly value={mfa.setupKey||''} autoComplete="off" spellCheck={false}/><p style={{fontSize:12,textAlign:'left',margin:'8px 0'}}>In your authenticator app, add a time-based account manually using this key, 6 digits and 30-second interval. Keep it private; do not screenshot or share it. Enrollment is confirmed only when a valid code is entered.</p></div>}
          <div className="input-container"><label htmlFor="mfa-code">6-digit authenticator code</label><input id="mfa-code" type="text" inputMode="numeric" autoComplete="one-time-code" maxLength={6} pattern="[0-9]{6}" required value={code} onChange={e=>setCode(e.target.value.replace(/[^0-9]/g,''))}/></div>
          <p style={{fontSize:12}}>Challenge expires at {new Date(mfa.expiresAt).toLocaleTimeString()}. Five failed attempts lock it.</p>
          <button type="submit" disabled={loading||!/^\d{6}$/.test(code)} className="submit-btn">{loading?'Verifying…':'Verify and sign in'}</button>
          <button type="button" disabled={loading} className="toggle-btn" onClick={restartMfa}>Restart sign-in</button>
        </form>:<form onSubmit={handleSubmit}>
          {error && <div className="error-banner">{error}</div>}

          <div className="input-container">
            <label>Email</label>
            <input
              type="email"
              placeholder="Enter Email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
            />
          </div>

          <div className="input-container">
            <label>Password</label>
            <input
              type={showPass ? "text" : "password"}
              placeholder="Enter password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
            <button
              type="button"
              className="toggle-btn"
              onClick={() => setShowPass(!showPass)}
            >
              {showPass ? "Hide Password" : "Show Password"}
            </button>
          </div>

          <button type="submit" className="submit-btn">
            {loading ? "Loading..." : "Admin Login"}
          </button>
        </form>}
        {!mfa&&<p style={{marginTop:16,marginBottom:0}}><Link to="/recover-staff">Staff recovery (isolated pilot)</Link></p>}
      </div>
    </div>
  );
};

export default AdminLogin;