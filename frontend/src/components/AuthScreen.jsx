import React, { useState } from 'react';
import { Shield, Mail, KeyRound, Loader2, ArrowLeft } from 'lucide-react';
import { auth } from '../lib/api';

/**
 * AuthScreen — registration + OTP verification flow.
 * Login/registration is based on OTP + email verification via SMTP.
 * No passwords, no third-party API.
 */
export default function AuthScreen({ onAuthed }) {
  const [step, setStep] = useState('email'); // email -> otp
  const [email, setEmail] = useState('');
  const [code, setCode] = useState('');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  const submitEmail = async (e) => {
    e.preventDefault();
    setError('');
    setLoading(true);
    try {
      await auth.register(email.trim());
      setStep('otp');
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  const resendOtp = async () => {
    setError('');
    setLoading(true);
    try {
      await auth.requestOtp(email.trim());
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  const submitOtp = async (e) => {
    e.preventDefault();
    setError('');
    setLoading(true);
    try {
      const res = await auth.verifyOtp(email.trim(), code.trim());
      onAuthed(res);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="auth-screen">
      <div className="auth-logo">
        <Shield size={46} strokeWidth={2.2} />
      </div>
      <div className="auth-title">SecuCall</div>
      <div className="auth-sub">
        QUIC + double-E2EE calling. No WebRTC, no WebSockets, no data stored.
      </div>

      {step === 'email' && (
        <form onSubmit={submitEmail} style={{ width: '100%', animation: 'fadeInUp 0.4s var(--ease) both' }}>
          <div style={{ position: 'relative', marginBottom: 16 }}>
            <Mail
              size={20}
              style={{
                position: 'absolute', left: 16, top: '50%', transform: 'translateY(-50%)',
                color: 'var(--text-faint)', pointerEvents: 'none',
              }}
            />
            <input
              className="field"
              type="email"
              placeholder="Email address"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              autoCapitalize="none"
              autoComplete="email"
              required
              style={{ paddingLeft: 46 }}
            />
          </div>
          <button className="btn" disabled={loading}>
            {loading ? (
              <><Loader2 size={20} className="spin" /> Sending…</>
            ) : (
              <><Mail size={20} /> Send verification code</>
            )}
          </button>
          {error && <div className="error-text">{error}</div>}
          <div className="info-text">
            A 6-digit code is emailed to you via SMTP. It expires in 3 minutes.
          </div>
        </form>
      )}

      {step === 'otp' && (
        <form onSubmit={submitOtp} style={{ width: '100%', animation: 'fadeInUp 0.4s var(--ease) both' }}>
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            style={{ marginBottom: 16, width: 'auto', padding: '6px 10px' }}
            onClick={() => { setStep('email'); setError(''); }}
          >
            <ArrowLeft size={16} /> Back
          </button>
          <div className="info-text" style={{ marginBottom: 16 }}>
            Enter the code sent to <strong>{email}</strong>.
          </div>
          <div style={{ position: 'relative', marginBottom: 16 }}>
            <KeyRound
              size={20}
              style={{
                position: 'absolute', left: 16, top: '50%', transform: 'translateY(-50%)',
                color: 'var(--text-faint)', pointerEvents: 'none',
              }}
            />
            <input
              className="field"
              type="text"
              inputMode="numeric"
              pattern="[0-9]*"
              placeholder="6-digit code"
              value={code}
              onChange={(e) => setCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
              maxLength={6}
              required
              style={{ paddingLeft: 46, letterSpacing: '0.5em', fontSize: 18 }}
            />
          </div>
          <button className="btn" disabled={loading || code.length < 6}>
            {loading ? (
              <><Loader2 size={20} className="spin" /> Verifying…</>
            ) : (
              'Verify & enter'
            )}
          </button>
          <button
            type="button"
            className="btn btn-secondary"
            style={{ marginTop: 10 }}
            onClick={resendOtp}
            disabled={loading}
          >
            Resend code
          </button>
          {error && <div className="error-text">{error}</div>}
        </form>
      )}
    </div>
  );
}
