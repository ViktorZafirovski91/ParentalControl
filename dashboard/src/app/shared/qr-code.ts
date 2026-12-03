import { ChangeDetectionStrategy, Component, computed, input } from '@angular/core';
import qrcode from 'qrcode-generator';

/** Quiet zone required around a QR symbol (ISO/IEC 18004), in modules. */
const QUIET_ZONE = 4;

export interface QrMatrix {
  readonly size: number;
  /** One SVG path covering every dark module, in module units. */
  readonly path: string;
}

/**
 * Encodes text as a QR matrix entirely in the browser (ADR-0006). The value (an otpauth URI with the TOTP
 * secret) never leaves the page: no external QR service, no image upload.
 */
export function encodeQr(value: string): QrMatrix {
  // Byte mode with the library's default single-byte conversion: make the input ASCII first. The backend
  // already percent-encodes the label; this only guards against a future non-ASCII character.
  const ascii = value.replace(/[^\x20-\x7e]+/g, (chars) => encodeURIComponent(chars));
  const qr = qrcode(0, 'M');
  qr.addData(ascii, 'Byte');
  qr.make();

  const count = qr.getModuleCount();
  const segments: string[] = [];
  for (let row = 0; row < count; row++) {
    for (let col = 0; col < count; col++) {
      if (qr.isDark(row, col)) {
        segments.push(`M${col + QUIET_ZONE} ${row + QUIET_ZONE}h1v1h-1z`);
      }
    }
  }
  return { size: count + QUIET_ZONE * 2, path: segments.join('') };
}

/**
 * Renders a QR code as inline SVG through attribute bindings only (no innerHTML, no sanitizer bypass), so it
 * works under the strict CSP.
 */
@Component({
  selector: 'fs-qr-code',
  template: `
    <svg
      class="qr"
      role="img"
      [attr.aria-label]="label()"
      [attr.viewBox]="'0 0 ' + matrix().size + ' ' + matrix().size"
      shape-rendering="crispEdges"
      xmlns="http://www.w3.org/2000/svg"
    >
      <rect width="100%" height="100%" fill="#ffffff" />
      <path [attr.d]="matrix().path" fill="#000000" />
    </svg>
  `,
  styles: `
    :host {
      display: block;
      width: 100%;
      max-width: 15rem;
    }
    .qr {
      display: block;
      width: 100%;
      height: auto;
      border: 1px solid #c7ced6;
    }
  `,
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class QrCode {
  readonly value = input.required<string>();
  readonly label = input('QR code');

  protected readonly matrix = computed(() => encodeQr(this.value()));
}
