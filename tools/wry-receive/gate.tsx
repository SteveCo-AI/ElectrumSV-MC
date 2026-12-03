import React from 'react';
import { createRoot } from 'react-dom/client';
import { invoke } from '@tauri-apps/api/core';
import { ReceiveView } from '../../gui/src/views/ReceiveView';
import { useStore } from '../../gui/src/store';
import '../../gui/src/index.css';

const pause = (ms: number) => new Promise(resolve => setTimeout(resolve, ms));
async function until<T>(f: () => T | null | false, label: string): Promise<T> {
  for (let i = 0; i < 600; i++) { const value = f(); if (value) return value; await pause(100); }
  throw new Error(label);
}
function setInput(input: HTMLInputElement, value: string) {
  Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!.call(input,value);
  input.dispatchEvent(new Event('input',{ bubbles:true }));
}
async function expectedSvg(data: string) {
  const result = await invoke<{ svg: string }>('generate_qr', { req: { data, ecLevel:null, scale:10, quietZone:4, foreground:null, background:null, moduleShape:null } });
  const container = document.createElement('div'); container.innerHTML = result.svg;
  return container.querySelector('svg');
}
async function run() {
  let stage = 'identity';
  try {
    const init = await invoke<{ path:string; token:string; account:number }>('receive_identity');
    useStore.setState({ activeWalletPath:init.path, walletInstanceToken:init.token, activeAccountId:init.account });
    createRoot(document.getElementById('root')!).render(<ReceiveView />);
    stage = 'addresses'; const address = await until(() => document.querySelector<HTMLDivElement>('.font-mono.text-sm.text-gray-100')?.textContent || null,stage);
    await until(() => document.querySelectorAll('button').length > 1 && [...document.querySelectorAll('button')].filter(b => b.textContent === 'Show QR').length === 2,stage);
    setInput(document.querySelector<HTMLInputElement>('input[placeholder="Amount (satoshis)"]')!,'9007199254740990');
    setInput(document.querySelector<HTMLInputElement>('input[placeholder="Label (optional)"]')!,'R & D');
    stage = 'request'; [...document.querySelectorAll('button')].find(b => b.textContent === 'Request')!.click();
    const uri = await until(() => [...document.querySelectorAll('div')].map(el => el.textContent || '').find(s => /^bitcoinsv:[^?]+\?amount=90071992\.5474099&label=R%20%26%20D$/.test(s)) || null,stage);
    const payment = await until(() => document.querySelector<SVGElement>('[aria-label="Payment request QR code"] svg'),stage);
    const fits = (svg: SVGElement) => {
      const image = svg.getBoundingClientRect(), container = svg.parentElement!.getBoundingClientRect();
      return image.width > 0 && image.height > 0 && image.width <= container.width && image.height <= container.height;
    };
    if (!fits(payment)) throw new Error('payment QR overflows');
    const expectedPayment = await expectedSvg(uri);
    if (!expectedPayment || !payment.isEqualNode(expectedPayment)) throw new Error('payment QR differs');
    if (document.querySelectorAll('[aria-label^="QR code for "] svg').length) throw new Error('payment QR attached to address');
    stage = 'address-qr'; [...document.querySelectorAll('button')].find(b => b.textContent === 'Show QR')!.click();
    const addressQr = await until(() => document.querySelector<SVGElement>(`[aria-label="QR code for ${address}"] svg`),stage);
    if (!fits(addressQr)) throw new Error('address QR overflows');
    const expectedAddress = await expectedSvg(address);
    if (!expectedAddress || !addressQr.isEqualNode(expectedAddress) || !payment.isConnected) throw new Error('address QR differs');
    stage = 'stale-token';
    for (const [method,params] of [
      ['get_receive_address',{ accountId:init.account, walletInstanceToken:'stale' }],
      ['create_payment_request',{ accountId:init.account, amount:1, label:null, walletInstanceToken:'stale' }],
    ] as const) {
      let rejected = false; try { await invoke(method,params); } catch { rejected = true; }
      if (!rejected) throw new Error('stale token accepted');
    }
    stage = 'database'; await invoke('receive_observe',{ uri, paymentSvg:payment.outerHTML, addressSvg:addressQr.outerHTML, addressText:address });
    window.location.assign('https://wallet-receive.invalid/pass');
  } catch { window.location.assign(`https://wallet-receive.invalid/fail-${stage}`); }
}
void run();
