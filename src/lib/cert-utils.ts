import forge from 'node-forge';
import type { CertificateInfo } from './types';

export function analyzeCert(certText: string): CertificateInfo | null {
    try {
        const cert = forge.pki.certificateFromPem(certText);
        const subject = cert.subject.getField('CN')?.value || 'Unknown';
        const issuer = cert.issuer.getField('CN')?.value || 'Unknown';

        let isCA = false;
        const bc = cert.getExtension('basicConstraints') as any;
        if (bc) isCA = bc.cA === true;

        let type: 'domain' | 'intermediate' | 'root' = 'intermediate';
        if (subject === issuer) {
            type = 'root';
        } else if (!isCA) {
            type = 'domain';
        }

        return {
            text: certText.trim(),
            subject,
            issuer,
            type,
            modulus: (cert.publicKey as any).n.toString(16),
            notAfter: cert.validity.notAfter
        };
    } catch (e) {
        return null;
    }
}