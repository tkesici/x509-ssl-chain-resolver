export interface CertificateInfo {
    text: string;
    subject: string;
    issuer: string;
    type: 'domain' | 'intermediate' | 'root';
    modulus: string;
    notAfter: Date;
}

export interface PrivateKeyInfo {
    name: string;
    content: string;
}