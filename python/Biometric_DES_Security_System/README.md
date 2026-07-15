cat > README.md <<'EOF'
# AegisVault

AegisVault is a biometric-controlled secure file decryption system that combines cryptography and facial authentication to protect confidential information.

The project began as an Information Security laboratory exercise involving DES and RSA, then evolved into a desktop security application that only releases the DES decryption key after successful facial verification.

## Features

- DES file encryption and decryption
- RSA key generation, encryption and decryption experiments
- Face enrollment using OpenCV LBPH
- Webcam-based authentication
- Image-based authentication
- Automatic DES key release after successful verification
- Secure message decryption
- Authentication audit logging
- Professional Tkinter desktop interface
- DES and RSA performance analysis

## Technologies

- Java
- Python 3
- OpenCV
- Tkinter
- PyCryptodome
- NumPy
- Pillow

## Project Structure

```text
Biometric_DES_Security_System/
├── app.py
├── requirements.txt
├── README.md
├── .gitignore
├── assets/
├── biometric_data/
├── crypto_data/
├── logs/
└── test_images/
