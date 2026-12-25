import {apiFetch} from '../../lib/session';
import React, { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';

const Login = () => {
  const navigate = useNavigate();
  const [formData, setFormData] = useState({ email: '', password: '' });
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  const [mfa,setMfa]=useState(null),[code,setCode]=useState('');

  const colors = {
    primary: "#2563eb",
    dark: "#1e293b",
    lightText: "#64748b",
    white: "#ffffff",
    borderColor: "#e2e8f0"
  };

  const handleLogin = async (e) => {
    e.preventDefault();
    setError('');

    if (!formData.email || !formData.password) {
      setError('Email aur password dono fill karein.');
      return;
    }

    setLoading(true);

    try {
      const apiBase = "";
      const res = await apiFetch(`${apiBase}/api/student/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ 
          email: formData.email,       // ✅ formData se lo
          password: formData.password  // ✅ formData se lo
        })
      });

      const json = await res.json();

    // ✅ Naya — sab possible formats handle karta hai
if (res.ok) {
  if(res.status===202&&json.mfaRequired===true){setMfa(json);setFormData(old=>({...old,password:''}));setCode('');setLoading(false);}
  else if(res.status===200)navigate(json.workflowEnabled?'/workflow':'/student/dashboard');
  else {setError('Unexpected authentication response. Restart sign-in.');setLoading(false);}
} else {
        setError(json.msg || 'Invalid email ya password.');
        setLoading(false);
      }

    } catch (err) {
      setError('Server se connect nahi ho pa raha. Dobara try karein.',err);
      setLoading(false);
    }
  };

  async function confirmMfa(e){
    e.preventDefault();if(!mfa||loading||!/^\d{6}$/.test(code))return;setLoading(true);setError('');const entered=code;setCode('');
    try{const response=await apiFetch('/api/v2/student-mfa/confirm',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({challenge:mfa.challenge,code:entered})});const data=await response.json().catch(()=>null);
      if(response.ok&&data?.role==='Student'&&data.workflowEnabled===true){setMfa(null);setFormData({email:'',password:''});navigate('/workflow',{replace:true});}
      else setError(data?.msg||'Verification could not be confirmed. Restart sign-in if needed.');
    }catch{setError('Verification could not be confirmed. Restart sign-in if needed.');}finally{setLoading(false);}
  }
  function restartMfa(){setMfa(null);setCode('');setFormData(old=>({...old,password:''}));setError('');}
  const inputStyle = {
    width: '100%',
    padding: '12px 14px',
    borderRadius: '10px',
    border: `1px solid ${colors.borderColor}`,
    fontSize: '14px',
    outline: 'none',
    marginBottom: '18px',
    color: colors.dark,
    boxSizing: 'border-box'
  };

  return (
    <div style={{ backgroundColor: '#f8fafc', minHeight: '100vh', fontFamily: "'Inter', sans-serif", display: 'flex', flexDirection: 'column' }}>

      <nav style={{ padding: '16px 5%', backgroundColor: colors.white, borderBottom: `1px solid ${colors.borderColor}`, textAlign: 'center' }}>
        <div style={{ fontSize: '20px', fontWeight: '800', color: colors.primary }}>
          GRS Demo Institution
        </div>
      </nav>

      <div style={{ flex: 1, display: 'flex', alignItems: 'center', justifyContent: 'center', padding: '40px 20px' }}>
        <div style={{
          backgroundColor: colors.white,
          borderRadius: '16px',
          border: `1px solid ${colors.borderColor}`,
          boxShadow: '0 4px 24px rgba(0,0,0,0.07)',
          padding: '40px 36px',
          width: '100%',
          maxWidth: '420px'
        }}>

          <div style={{
            width: '60px', height: '60px',
            background: 'linear-gradient(135deg, #6C63FF, #3ECFCF)',
            borderRadius: '50%',
            display: 'flex', alignItems: 'center', justifyContent: 'center',
            fontSize: '26px', margin: '0 auto 20px'
          }}>👨‍🎓</div>

          <h2 style={{ textAlign: 'center', fontSize: '22px', fontWeight: '700', color: colors.dark, marginBottom: '6px' }}>
            Student Login
          </h2>
          <p style={{ textAlign: 'center', color: colors.lightText, fontSize: '13px', marginBottom: '28px' }}>
           Please log in to access your account
          </p>
  
          {error && (   
            <div style={{
              background: '#fef2f2', border: '1px solid #fecaca',
              color: '#dc2626', padding: '10px 14px',
              borderRadius: '8px', fontSize: '13px', marginBottom: '16px'
            }}>
              {error}
            </div>
          )}

          {mfa?<form onSubmit={confirmMfa}>
            <h3>Authenticator verification</h3>
            {mfa.enrollmentRequired?<><p>Set up a time-based authenticator using this private key. Never share or screenshot it.</p><label>Private setup key<input aria-label="Private setup key" style={inputStyle} readOnly value={mfa.setupKey||''} autoComplete="off" spellCheck={false}/></label></>:<p>Enter a fresh six-digit authenticator code.</p>}
            <label>Authenticator code<input style={inputStyle} inputMode="numeric" autoComplete="one-time-code" maxLength={6} value={code} onChange={e=>setCode(e.target.value.replace(/[^0-9]/g,''))} required/></label>
            <button type="submit" disabled={loading||code.length!==6} style={{width:'100%',padding:12,background:colors.primary,color:'white',border:0,borderRadius:8}}>{loading?'Verifying…':'Verify code'}</button>
            <button type="button" disabled={loading} onClick={restartMfa} style={{marginTop:12}}>Restart sign-in</button>
          </form>:<form onSubmit={handleLogin}>
            <label style={{ fontSize: '13px', fontWeight: '600', color: '#374151', display: 'block', marginBottom: '6px' }}>
              Email
            </label>
            <input
              style={inputStyle}
              type="email"
              placeholder="Enter your email"
              value={formData.email}
              onChange={(e) => setFormData({ ...formData, email: e.target.value })}
            />

            <label style={{ fontSize: '13px', fontWeight: '600', color: '#374151', display: 'block', marginBottom: '6px' }}>
              Password
            </label>
            <input
              style={inputStyle}
              type="password"
              placeholder="Enter your password"
              value={formData.password}
              onChange={(e) => setFormData({ ...formData, password: e.target.value })}
            />

            <button
              type="submit"
              disabled={loading}
              style={{
                width: '100%', padding: '13px',
                background: loading ? '#93c5fd' : colors.primary,
                color: 'white', border: 'none',
                borderRadius: '10px', fontSize: '15px',
                fontWeight: '600', cursor: loading ? 'not-allowed' : 'pointer',
              }}
            >
              {loading ? 'Logging in...' : 'Sign In to Portal'}
            </button>
          </form>}

          <p style={{textAlign:'center',marginTop:16,fontSize:13}}><Link to="/recover-student">Student recovery (isolated pilot)</Link></p>
          <div style={{ textAlign: 'center', marginTop: '18px', fontSize: '13px', color: colors.lightText }}>
            <Link to="/register" style={{ color: colors.primary, fontWeight: '600', textDecoration: 'none' }}>
            No account? Sign up here
            </Link>
          </div>

          <div style={{ textAlign: 'center', marginTop: '10px', fontSize: '13px', color: colors.lightText }}>
            <Link to="/" style={{ color: colors.primary, fontWeight: '600', textDecoration: 'none' }}>
              ← Back to Home
            </Link>
          </div>
        </div>
      </div>

      <footer style={{ textAlign: 'center', padding: '24px', color: '#94a3b8', fontSize: '12px' }}>
        © 2026 GRS Demo Institution Secure Management System.
      </footer>
    </div>
  );
};

export default Login; 
