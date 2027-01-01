import React, { useState, useEffect, useRef, useCallback } from 'react';
import QRCode from 'qrcode';
import { Html5Qrcode } from 'html5-qrcode';
import {
  QrCode,
  ScanLine,
  Copy,
  Loader2,
  Check,
  X,
  Share2,
  Camera,
} from 'lucide-react';
import { invites } from '../lib/api';

/**
 * QrScreen — QR code generator + scanner.
 *
 * - Generate: shows your invite link as a QR code that others can scan to
 *   add you as a friend. Also shows the raw link with a copy button.
 * - Scan: opens the camera and scans a friend's invite QR code. On success
 *   it sends the friend request automatically and returns the result.
 */
export default function QrScreen({ onToast, onInviteAccepted }) {
  const [mode, setMode] = useState('generate'); // generate | scan
  const [qrDataUrl, setQrDataUrl] = useState(null);
  const [inviteUrl, setInviteUrl] = useState('');
  const [loading, setLoading] = useState(true);
  const [copied, setCopied] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [scanError, setScanError] = useState('');
  const scannerRef = useRef(null);
  const html5ScannerRef = useRef(null);

  // Generate the invite QR code on mount.
  const generateInvite = useCallback(async () => {
    setLoading(true);
    try {
      const res = await invites.create();
      const url = res.url;
      setInviteUrl(url);
      const dataUrl = await QRCode.toDataURL(url, {
        width: 280,
        margin: 1,
        color: { dark: '#0a0b14', light: '#ffffff' },
      });
      setQrDataUrl(dataUrl);
    } catch (err) {
      onToast?.(err.message);
    } finally {
      setLoading(false);
    }
  }, [onToast]);

  useEffect(() => {
    generateInvite();
    return () => {
      if (html5ScannerRef.current) {
        html5ScannerRef.current.stop().then(() => {}).catch(() => {});
        html5ScannerRef.current = null;
      }
    };
  }, [generateInvite]);

  const copyLink = async () => {
    try {
      await navigator.clipboard.writeText(inviteUrl);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      onToast?.('Could not copy');
    }
  };

  const startScan = async () => {
    setScanError('');
    setScanning(true);
    try {
      const scanner = new Html5Qrcode('qr-reader');
      html5ScannerRef.current = scanner;
      await scanner.start(
        { facingMode: 'environment' },
        { fps: 10, qrbox: { width: 220, height: 220 } },
        async (decodedText) => {
          // The decoded text should be an invite URL containing ?invite=TOKEN
          await stopScan();
          handleScanned(decodedText);
        },
        () => { /* per-frame errors, ignored */ }
      );
    } catch (err) {
      setScanError(
        'Could not access camera. Check permissions and try again.'
      );
      setScanning(false);
    }
  };

  const stopScan = useCallback(async () => {
    setScanning(false);
    if (html5ScannerRef.current) {
      try {
        await html5ScannerRef.current.stop();
        await html5ScannerRef.current.clear();
      } catch { /* ignore */ }
      html5ScannerRef.current = null;
    }
  }, []);

  const handleScanned = async (decodedText) => {
    try {
      // Extract the invite token from the URL.
      let token = decodedText;
      const match = decodedText.match(/[?&]invite=([^&\s]+)/);
      if (match) token = decodeURIComponent(match[1]);
      if (!token || token === decodedText && !decodedText.includes('invite=')) {
        // Maybe the scanned text is just a raw token.
        if (!decodedText.includes('invite=')) token = decodedText.trim();
      }
      const res = await invites.accept(token);
      const msg = res?.status === 'already_friends' ? 'Already friends!'
        : res?.status === 'request_exists' ? 'Request already sent'
        : res?.status === 'request_sent' ? 'Friend request sent!'
        : 'Invite accepted';
      onToast?.(msg);
      onInviteAccepted?.();
    } catch (err) {
      onToast?.(err.message);
    } finally {
      setMode('generate');
    }
  };

  return (
    <div className="content">
      {/* Mode toggle */}
      <div className="row" style={{ marginBottom: 20 }}>
        <button
          className={`btn btn-sm ${mode === 'generate' ? '' : 'btn-secondary'}`}
          style={{ flex: 1 }}
          onClick={() => { if (mode !== 'generate') { stopScan(); setMode('generate'); } }}
        >
          <QrCode size={16} /> Generate
        </button>
        <button
          className={`btn btn-sm ${mode === 'scan' ? '' : 'btn-secondary'}`}
          style={{ flex: 1 }}
          onClick={() => { if (mode !== 'scan') setMode('scan'); }}
        >
          <ScanLine size={16} /> Scan
        </button>
      </div>

      {mode === 'generate' && (
        <div className="animate-in">
          <div className="qr-card">
            <div className="section-label" style={{ margin: 0, width: '100%', justifyContent: 'center' }}>
              Your invite link
            </div>
            {loading ? (
              <div className="spinner spinner-lg" />
            ) : qrDataUrl ? (
              <div className="qr-frame">
                <img src={qrDataUrl} alt="Invite QR code" width={280} height={280} />
              </div>
            ) : (
              <div className="empty-state">Failed to generate QR code.</div>
            )}

            {inviteUrl && (
              <>
                <div className="link-box">
                  <span className="link-text">{inviteUrl}</span>
                  <button
                    className="btn btn-secondary btn-sm"
                    style={{ padding: '8px 14px', flexShrink: 0 }}
                    onClick={copyLink}
                  >
                    {copied ? <Check size={16} /> : <Copy size={16} />}
                    {copied ? 'Copied' : 'Copy'}
                  </button>
                </div>
                <div className="info-text" style={{ textAlign: 'center', margin: 0 }}>
                  Share this QR code or link. Anyone who opens it can add you as a friend.
                </div>
                <button
                  className="btn btn-secondary btn-sm"
                  style={{ width: 'auto', padding: '8px 18px' }}
                  onClick={generateInvite}
                >
                  <Share2 size={15} /> Regenerate
                </button>
              </>
            )}
          </div>
        </div>
      )}

      {mode === 'scan' && (
        <div className="animate-in" style={{ textAlign: 'center' }}>
          <div className="info-text" style={{ marginBottom: 16 }}>
            Point the camera at a friend's invite QR code.
          </div>
          <div className="scanner-wrap">
            <div id="qr-reader" style={{ width: '100%', height: '100%' }} />
            {!scanning && !scanError && (
              <div className="scanner-frame" />
            )}
            {scanning && <div className="scanner-line" />}
          </div>

          {scanError ? (
            <div className="error-text" style={{ marginBottom: 16 }}>{scanError}</div>
          ) : !scanning ? (
            <button className="btn" onClick={startScan}>
              <Camera size={20} /> Start camera
            </button>
          ) : (
            <button className="btn btn-danger" onClick={stopScan}>
              <X size={20} /> Stop scanning
            </button>
          )}

          <div className="info-text" style={{ marginTop: 16 }}>
            You'll need camera permission. The scanned invite sends a friend
            request automatically.
          </div>
        </div>
      )}
    </div>
  );
}
