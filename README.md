# X509 SSL Chain Resolver
A lightweight Svelte-based web tool to validate SSL certificates, match them with private keys, and generate the correct certificate chain for Kubernetes TLS secrets.

## Features
Drag & Drop: Easily upload .crt, .cer, and .key files.

Automatic Chain Ordering: Correctly orders Domain (Leaf), Intermediate, and Root certificates.

Key Validation: Checks if the uploaded Private Key matches the Domain certificate using modulus comparison.

K8s Ready: Generates a ready-to-use kubectl command to create a TLS secret.

Privacy: All processing happens locally in your browser using forge.js. No data is uploaded to any server.

## How to Use
Enter the Secret Name and Namespace you intend to use in Kubernetes.

Drop your certificate files and private key into the drop zone.

The tool will validate the files and display the resolved chain.

Copy the generated kubectl command or download the fullchain.pem file.