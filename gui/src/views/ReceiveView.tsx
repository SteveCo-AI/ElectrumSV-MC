// Receive view — address list with QR codes, Payment Requests (Phase 5)
// QR code generated via PicQr Rust backend (replaces qrcode npm package).
// BIP276 bitcoin-script:// URI parser added (Phase 6).
import { useEffect, useState, useCallback, useRef } from 'react';
import { api } from '../api';
import { useStore } from '../store';

interface AddressInfo {
  address: string;
  key_id: number | null;
  label?: string;
}

function validatePaymentRequest(result: { uri: string; address: string; amount: number | null; label: string | null; paymentrequest_id: number }, amount: number | null, label: string | undefined) {
  if (!result || typeof result.uri !== 'string' || typeof result.address !== 'string' || !result.address ||
      result.amount !== (amount ?? 0) || result.label !== (label || null) || !Number.isSafeInteger(result.paymentrequest_id)) {
    throw new Error('Invalid payment request response');
  }
  const parts = result.uri.split('?');
  if (parts.length > 2 || parts[0] !== `bitcoinsv:${result.address}`) throw new Error('Payment request address mismatch');
  const params = new URLSearchParams(parts[1] ?? '');
  if ([...params.keys()].some(key => key !== 'amount' && key !== 'label')) throw new Error('Invalid payment request parameters');
  let expectedAmount: string | null = null;
  if (amount !== null) {
    const sats = BigInt(amount);
    const whole = sats / 100000000n;
    const fraction = (sats % 100000000n).toString().padStart(8, '0').replace(/0+$/, '');
    expectedAmount = fraction ? `${whole}.${fraction}` : whole.toString();
  }
  if (params.getAll('amount').length !== Number(expectedAmount !== null) || params.get('amount') !== expectedAmount ||
      params.getAll('label').length !== Number(!!label) || params.get('label') !== (label || null)) {
    throw new Error('Payment request details mismatch');
  }
}

// BIP276 parse result matching Rust `Bip276Result`.
interface Bip276Result {
  valid: boolean;
  prefix: string | null;
  version: number | null;
  network: number | null;
  data_hex: string | null;
  error: string | null;
}

// Map a BIP276 network byte to a human-readable name.
// 1 = Mainnet, 2 = Testnet, 3 = STN (scaling testnet), 4 = Regtest. Byte 0 is invalid.
function networkName(byte: number | null): string {
  switch (byte) {
    case 1: return 'Mainnet';
    case 2: return 'Testnet';
    case 3: return 'STN';
    case 4: return 'Regtest';
    default: return byte !== null ? `Unknown (${byte})` : 'Unknown';
  }
}

export function ReceiveView() {
  const { activeAccountId, activeWalletPath, walletInstanceToken, setError } = useStore();
  const context = useRef({ wallet: activeWalletPath, token: walletInstanceToken, account: activeAccountId, generation: 0 });
  if (context.current.wallet !== activeWalletPath || context.current.token !== walletInstanceToken || context.current.account !== activeAccountId) {
    context.current = { wallet: activeWalletPath, token: walletInstanceToken, account: activeAccountId, generation: context.current.generation + 1 };
  }
  const qrGeneration = useRef({ address: 0, payment: 0, script: 0 });
  const requestInFlight = useRef(false);
  const [requestBusy, setRequestBusy] = useState(false);
  const [addresses, setAddresses] = useState<AddressInfo[]>([]);
  const [loading, setLoading] = useState(true);
  const [showQR, setShowQR] = useState<string | null>(null);
  const [addressQrSvg, setAddressQrSvg] = useState<string | null>(null);
  const [paymentQrSvg, setPaymentQrSvg] = useState<string | null>(null);
  const [scriptQrSvg, setScriptQrSvg] = useState<string | null>(null);
  const [paymentAmount, setPaymentAmount] = useState('');
  const [paymentLabel, setPaymentLabel] = useState('');
  const [paymentUri, setPaymentUri] = useState<string | null>(null);
  const [editingLabel, setEditingLabel] = useState<number | null>(null);
  const [labelInput, setLabelInput] = useState('');

  // BIP276 URI parser state
  const [bip276Input, setBip276Input] = useState('');
  const [bip276Result, setBip276Result] = useState<Bip276Result | null>(null);
  const [bip276Busy, setBip276Busy] = useState(false);
  const [bip276ShowQR, setBip276ShowQR] = useState(false);

  const generateQR = useCallback(async (text: string, kind: 'address' | 'payment' | 'script', generation = context.current.generation) => {
    const request = ++qrGeneration.current[kind];
    const setSvg = kind === 'address' ? setAddressQrSvg : kind === 'payment' ? setPaymentQrSvg : setScriptQrSvg;
    try {
      const result = await api.generateQr(text, {
        scale: 10,
        quietZone: 4,
      });
      if (context.current.generation === generation && qrGeneration.current[kind] === request) setSvg(result.svg);
    } catch {
      if (context.current.generation === generation && qrGeneration.current[kind] === request) {
        setSvg(null);
        setError('QR code generation failed');
      }
    }
  }, [setError]);

  const loadAddress = async (generation = context.current.generation) => {
    if (activeAccountId === null || !activeWalletPath || !walletInstanceToken) return;
    setLoading(true);
    try {
      const r = await api.getReceiveAddress(activeAccountId, walletInstanceToken);
      if (context.current.generation !== generation) return;
      const newAddr = { address: r.address || '', key_id: r.keyinstance_id ?? r.key_id ?? null };
      if (newAddr.address && newAddr.address !== 'not_available') {
        setAddresses((prev) => {
          if (prev.some((a) => a.address === newAddr.address)) return prev;
          return [...prev, newAddr];
        });
      }
    } catch (e: unknown) {
      if (context.current.generation === generation) setError(`Receive address: ${typeof e === 'string' ? e : e instanceof Error ? e.message : 'creation failed'}. If the result was lost, inspect the wallet before retrying.`);
    } finally {
      if (context.current.generation === generation) setLoading(false);
    }
  };

  useEffect(() => {
    const generation = context.current.generation;
    setAddresses([]);
    setPaymentUri(null);
    setShowQR(null);
    setAddressQrSvg(null);
    setPaymentQrSvg(null);
    setScriptQrSvg(null);
    setEditingLabel(null);
    setBip276Result(null);
    setBip276ShowQR(false);
    setBip276Busy(false);
    requestInFlight.current = false;
    setRequestBusy(false);
    if (activeAccountId === null || !activeWalletPath || !walletInstanceToken) { setLoading(false); return; }
    setLoading(true);
    api.listReceiveAddresses(activeAccountId).then((items) => {
      if (context.current.generation !== generation) return;
      if (items.length) setAddresses(items.map((item) => ({ address: item.address, key_id: item.keyinstance_id })));
      else return loadAddress(generation);
    }).catch((e) => { if (context.current.generation === generation) setError(`Receive addresses: ${String(e)}`); })
      .finally(() => { if (context.current.generation === generation) setLoading(false); });
    return () => { if (context.current.generation === generation) context.current.generation++; };
  }, [activeAccountId, activeWalletPath, walletInstanceToken]);

  const handleNewAddress = async () => {
    await loadAddress();
  };

  const handleShowQR = async (addr: string) => {
    setShowQR(addr);
    setAddressQrSvg(null);
    await generateQR(addr, 'address');
  };

  const handleCopy = (addr: string) => {
    navigator.clipboard.writeText(addr).catch(() => {
      setError('Clipboard write failed');
    });
  };

  const handlePaymentRequest = async () => {
    if (activeAccountId === null || !activeWalletPath || !walletInstanceToken || requestInFlight.current) return;
    const generation = context.current.generation;
    const amount = paymentAmount === '' ? null : Number(paymentAmount);
    if (amount !== null && (!/^[1-9]\d*$/.test(paymentAmount) || !Number.isSafeInteger(amount))) {
      setError('Enter a positive whole number of satoshis.');
      return;
    }
    requestInFlight.current = true;
    setRequestBusy(true);
    qrGeneration.current.payment++;
    setPaymentUri(null);
    setPaymentQrSvg(null);
    try {
      const label = paymentLabel || undefined;
      const r = await api.createPaymentRequest(activeAccountId, amount, label, walletInstanceToken);
      if (context.current.generation !== generation) return;
      validatePaymentRequest(r, amount, label);
      setPaymentUri(r.uri);
      await generateQR(r.uri, 'payment', generation);
    } catch (e: unknown) {
      if (context.current.generation === generation) setError(`Payment request: ${typeof e === 'string' ? e : e instanceof Error ? e.message : 'creation failed'}. If the result was lost, inspect the wallet before retrying.`);
    } finally {
      if (context.current.generation === generation) { requestInFlight.current = false; setRequestBusy(false); }
    }
  };

  const handleSaveLabel = async (keyId: number, idx: number) => {
    const generation = context.current.generation;
    try {
      await api.setKeyLabel(keyId, labelInput, activeAccountId!);
      if (context.current.generation !== generation) return;
      setAddresses((prev) => prev.map((a, i) => i === idx ? { ...a, label: labelInput } : a));
    } catch (e: any) {
      if (context.current.generation === generation) setError(`Label: ${e.message}`);
    }
    if (context.current.generation === generation) setEditingLabel(null);
  };

  // Parse a bitcoin-script:// BIP276 URI via the Rust backend.
  const handleParseBip276 = async () => {
    const uri = bip276Input.trim();
    if (!uri) return;
    const generation = context.current.generation;
    qrGeneration.current.script++;
    setBip276Busy(true);
    setBip276ShowQR(false);
    setScriptQrSvg(null);
    try {
      const r = await api.parseBip276Uri(uri) as Bip276Result;
      if (context.current.generation === generation) setBip276Result(r);
    } catch (e: any) {
      if (context.current.generation === generation) setBip276Result({
        valid: false, prefix: null, version: null, network: null,
        data_hex: null, error: e?.message ?? 'parse failed',
      });
    } finally {
      if (context.current.generation === generation) setBip276Busy(false);
    }
  };

  // Show a QR code for the parsed BIP276 URI using the existing generateQR callback.
  const handleBip276ShowQR = async () => {
    if (!bip276Input.trim()) return;
    setBip276ShowQR(true);
    await generateQR(bip276Input.trim(), 'script');
  };

  return (
    <div className="p-4">
      <h2 className="text-lg font-semibold mb-4 text-accent">Receive BSV</h2>

      <div className="mb-4 flex gap-2">
        <button
          onClick={handleNewAddress}
          disabled={loading || !activeWalletPath || !walletInstanceToken || activeAccountId === null}
          className="bg-accent hover:bg-accent-hover text-white rounded-lg px-4 py-2 text-sm font-medium disabled:opacity-50 transition-colors"
        >
          {loading ? 'Loading…' : 'New Address'}
        </button>
      </div>

      {/* Payment Request */}
      <div className="bg-void-900 rounded-lg p-4 border border-void-700 mb-4">
        <div className="text-sm text-gray-400 mb-2">Payment Request (BIP21)</div>
        <div className="flex gap-2 mb-2">
          <input
            type="text"
            inputMode="numeric"
            disabled={requestBusy || !activeWalletPath || !walletInstanceToken || activeAccountId === null}
            value={paymentAmount}
            onChange={(e) => setPaymentAmount(e.target.value)}
            placeholder="Amount (satoshis)"
            className="w-32 bg-void-800 border border-void-700 rounded-lg px-3 py-2 text-sm text-gray-100 focus:border-accent outline-none"
          />
          <input
            type="text"
            disabled={requestBusy || !activeWalletPath || !walletInstanceToken || activeAccountId === null}
            value={paymentLabel}
            onChange={(e) => setPaymentLabel(e.target.value)}
            placeholder="Label (optional)"
            className="flex-1 bg-void-800 border border-void-700 rounded-lg px-3 py-2 text-sm text-gray-100 focus:border-accent outline-none"
          />
          <button
            onClick={handlePaymentRequest}
            disabled={requestBusy || !activeWalletPath || !walletInstanceToken || activeAccountId === null}
            className="bg-accent hover:bg-accent-hover text-white rounded-lg px-4 py-2 text-sm font-medium transition-colors"
          >
            Request
          </button>
        </div>
        {paymentUri && (
          <div>
            <div className="text-xs font-mono text-gray-400 break-all bg-void-800 p-2 rounded">{paymentUri}</div>
            {paymentQrSvg && <div role="img" aria-label="Payment request QR code" className="qr-code w-32 h-32 rounded-lg bg-white p-1 mt-2" dangerouslySetInnerHTML={{ __html: paymentQrSvg }} />}
          </div>
        )}
      </div>

      {addresses.length === 0 && !loading ? (
        <div className="text-gray-400">No addresses available.</div>
      ) : (
        <div className="space-y-3">
          {addresses.map((addrInfo, i) => (
            <div key={i} className="bg-void-900 rounded-lg p-4 border border-void-700 flex items-start gap-4">
              <div className="flex-shrink-0">
                {showQR === addrInfo.address ? (
                  addressQrSvg && (
                    <div
                      role="img"
                      aria-label={`QR code for ${addrInfo.address}`}
                      className="qr-code w-32 h-32 rounded-lg bg-white p-1"
                      dangerouslySetInnerHTML={{ __html: addressQrSvg }}
                    />
                  )
                ) : (
                  <button
                    onClick={() => handleShowQR(addrInfo.address)}
                    className="w-32 h-32 rounded-lg bg-void-800 flex items-center justify-center text-gray-400 hover:bg-void-700 transition-colors"
                  >
                    <span className="text-xs">Show QR</span>
                  </button>
                )}
              </div>
              <div className="flex-1 min-w-0">
                <div className="flex items-center gap-2 mb-1">
                  <span className="text-xs text-gray-400">Index #{i}</span>
                  {addrInfo.key_id !== null && (
                    <span className="text-xs text-gray-400">Key #{addrInfo.key_id}</span>
                  )}
                </div>
                <div className="font-mono text-sm text-gray-100 break-all bg-void-800 p-2 rounded mb-2">
                  {addrInfo.address || 'No address available'}
                </div>
                {/* Label */}
                <div className="mb-2">
                  {editingLabel === i ? (
                    <div className="flex gap-2">
                      <input
                        type="text"
                        value={labelInput}
                        onChange={(e) => setLabelInput(e.target.value)}
                        onKeyDown={(e) => {
                          if (e.key === 'Enter' && addrInfo.key_id !== null) handleSaveLabel(addrInfo.key_id, i);
                          if (e.key === 'Escape') setEditingLabel(null);
                        }}
                        placeholder="Label for this address"
                        className="flex-1 bg-void-800 border border-void-700 rounded px-2 py-1 text-xs text-gray-100 focus:border-accent outline-none"
                        autoFocus
                      />
                      <button
                        onClick={() => addrInfo.key_id !== null && handleSaveLabel(addrInfo.key_id, i)}
                        className="bg-accent text-white rounded px-2 py-1 text-xs"
                      >Save</button>
                    </div>
                  ) : (
                    <button
                      onClick={() => { setEditingLabel(i); setLabelInput(addrInfo.label || ''); }}
                      className="text-xs text-gray-400 hover:text-accent transition-colors"
                    >
                      {addrInfo.label || '— add label —'}
                    </button>
                  )}
                </div>
                <div className="flex gap-2">
                  <button
                    onClick={() => handleCopy(addrInfo.address)}
                    className="bg-void-700 hover:bg-void-600 text-gray-100 rounded-lg px-3 py-1.5 text-xs transition-colors"
                  >
                    Copy
                  </button>
                  {showQR === addrInfo.address && (
                    <button
                      onClick={() => { qrGeneration.current.address++; setShowQR(null); setAddressQrSvg(null); }}
                      className="bg-void-700 hover:bg-void-600 text-gray-100 rounded-lg px-3 py-1.5 text-xs transition-colors"
                    >
                      Hide QR
                    </button>
                  )}
                </div>
              </div>
            </div>
          ))}
        </div>
      )}
      {/* BIP276 bitcoin-script:// URI parser */}
      <div className="bg-void-900 rounded-lg p-4 border border-void-700 mt-6">
        <div className="text-sm text-gray-400 mb-2">BIP276 Script URI</div>
        <div className="flex gap-2 mb-3">
          <input
            type="text"
            value={bip276Input}
            onChange={(e) => setBip276Input(e.target.value)}
            onKeyDown={(e) => { if (e.key === 'Enter') handleParseBip276(); }}
            placeholder="bitcoin-script://..."
            className="flex-1 bg-void-800 border border-void-700 rounded-lg px-3 py-2 text-sm font-mono text-gray-100 focus:border-accent outline-none"
          />
          <button
            onClick={handleParseBip276}
            disabled={bip276Busy || !bip276Input.trim()}
            className="bg-accent hover:bg-accent-hover text-white rounded-lg px-4 py-2 text-sm font-medium disabled:opacity-50 transition-colors"
          >
            {bip276Busy ? 'Parsing…' : 'Parse'}
          </button>
        </div>

        {bip276Result && (
          <div className="mt-2">
            {bip276Result.valid ? (
              <div className="space-y-1">
                <div className="text-xs text-gray-400">
                  Prefix: <span className="text-gray-200">{bip276Result.prefix ?? '—'}</span>
                </div>
                <div className="text-xs text-gray-400">
                  Version: <span className="text-gray-200">{bip276Result.version ?? '—'}</span>
                </div>
                <div className="text-xs text-gray-400">
                  Network: <span className="text-gray-200">{networkName(bip276Result.network)}</span>
                </div>
                <div className="text-xs text-gray-400">
                  Data (hex): <span className="text-gray-200 font-mono break-all">{bip276Result.data_hex ?? '—'}</span>
                </div>
                <div className="flex gap-2 mt-2">
                  <button
                    onClick={handleBip276ShowQR}
                    className="bg-void-700 hover:bg-void-600 text-gray-100 rounded-lg px-3 py-1.5 text-xs transition-colors"
                  >
                    Show QR
                  </button>
                  {bip276ShowQR && (
                    <button
                      onClick={() => { qrGeneration.current.script++; setBip276ShowQR(false); setScriptQrSvg(null); }}
                      className="bg-void-700 hover:bg-void-600 text-gray-100 rounded-lg px-3 py-1.5 text-xs transition-colors"
                    >
                      Hide QR
                    </button>
                  )}
                </div>
                {bip276ShowQR && scriptQrSvg && (
                  <div
                    role="img"
                    aria-label="Script URI QR code"
                    className="qr-code w-32 h-32 rounded-lg bg-white p-1 mt-2"
                    dangerouslySetInnerHTML={{ __html: scriptQrSvg }}
                  />
                )}
              </div>
            ) : (
              <div className="text-xs text-red-400 break-all">
                {bip276Result.error ?? 'invalid URI'}
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
