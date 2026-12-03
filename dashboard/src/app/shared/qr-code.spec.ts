import { TestBed } from '@angular/core/testing';
// Dev-only decoder (jsqr 1.4.0, pinned exactly, Apache-2.0, no dependencies). It is an independent QR reader, so
// decoding what we render proves the symbol is scannable, not just that it has the right shape.
import jsQR from 'jsqr';

import { QrCode, QrMatrix, encodeQr } from './qr-code';

/** Same shape as the URI the backend sends (fake secret). */
const OTPAUTH_URI =
  'otpauth://totp/FamilySafety:parent%40example.test?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP' +
  '&issuer=FamilySafety&algorithm=SHA1&digits=6&period=30';

const PIXELS_PER_MODULE = 4;

/**
 * Rasterizes the rendered SVG path (`M{x} {y}h1v1h-1z` per dark module, quiet zone included) into RGBA pixels,
 * the way a camera would see the symbol, and decodes it with jsQR.
 */
function decodeRendered(size: number, path: string): string | null {
  const dark = new Set<string>();
  for (const match of path.matchAll(/M(\d+) (\d+)h1v1h-1z/g)) {
    dark.add(`${match[1]},${match[2]}`);
  }
  // Every segment must have been understood, or the raster would silently miss modules.
  expect(path.replace(/M\d+ \d+h1v1h-1z/g, '')).toBe('');

  const width = size * PIXELS_PER_MODULE;
  const pixels = new Uint8ClampedArray(width * width * 4);
  for (let y = 0; y < width; y++) {
    for (let x = 0; x < width; x++) {
      const isDark = dark.has(`${Math.floor(x / PIXELS_PER_MODULE)},${Math.floor(y / PIXELS_PER_MODULE)}`);
      const value = isDark ? 0 : 255;
      const offset = (y * width + x) * 4;
      pixels[offset] = value;
      pixels[offset + 1] = value;
      pixels[offset + 2] = value;
      pixels[offset + 3] = 255;
    }
  }
  return jsQR(pixels, width, width, { inversionAttempts: 'dontInvert' })?.data ?? null;
}

function decode(matrix: QrMatrix): string | null {
  return decodeRendered(matrix.size, matrix.path);
}

describe('encodeQr', () => {
  it('produces a square matrix with a 4-module quiet zone', () => {
    const matrix = encodeQr('otpauth://totp/FamilySafety:a%40b.test?secret=JBSWY3DPEHPK3PXP&issuer=FamilySafety');
    // Version n has 17 + 4n modules; plus 8 for the quiet zone.
    expect((matrix.size - 8 - 17) % 4).toBe(0);
    expect(matrix.path.startsWith('M4 4h1v1h-1z')).toBe(true); // finder pattern corner
  });

  it('decodes back to the exact otpauth URI (scannable by an independent reader)', () => {
    expect(decode(encodeQr(OTPAUTH_URI))).toBe(OTPAUTH_URI);
  });

  it('decodes a non-ASCII label as its percent-encoded form', () => {
    const value = 'otpauth://totp/Family:élodie@example.test?secret=ABC';
    expect(decode(encodeQr(value))).toBe('otpauth://totp/Family:%C3%A9lodie@example.test?secret=ABC');
  });

  it('accepts non-ASCII input without throwing', () => {
    expect(() => encodeQr('otpauth://totp/Family:élodie@example.test?secret=ABC')).not.toThrow();
  });
});

describe('QrCode component', () => {
  it('renders an accessible inline SVG without innerHTML', async () => {
    const fixture = TestBed.createComponent(QrCode);
    fixture.componentRef.setInput('value', 'otpauth://totp/x?secret=ABC');
    fixture.componentRef.setInput('label', 'QR code for your authenticator app');
    await fixture.whenStable();

    const svg = (fixture.nativeElement as HTMLElement).querySelector('svg')!;
    expect(svg.getAttribute('aria-label')).toBe('QR code for your authenticator app');
    expect(svg.getAttribute('viewBox')).toMatch(/^0 0 \d+ \d+$/);
    expect(svg.querySelector('path')?.getAttribute('d')?.length).toBeGreaterThan(100);
  });

  it('the rendered SVG decodes to the value it was given', async () => {
    const fixture = TestBed.createComponent(QrCode);
    fixture.componentRef.setInput('value', OTPAUTH_URI);
    await fixture.whenStable();

    const svg = (fixture.nativeElement as HTMLElement).querySelector('svg')!;
    const size = Number(svg.getAttribute('viewBox')!.split(' ')[2]);
    expect(decodeRendered(size, svg.querySelector('path')!.getAttribute('d')!)).toBe(OTPAUTH_URI);
  });
});
