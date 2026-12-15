# AUTOSAR Crypto Stack

![Language](https://img.shields.io/badge/Language-C-00599C?style=flat-square&logo=c&logoColor=white)
![Standard](https://img.shields.io/badge/Standard-AUTOSAR%20Classic-0055A4?style=flat-square)
![Project](https://img.shields.io/badge/Siemens%20GP-Grade%20A%2B-success?style=flat-square)

An **AUTOSAR Crypto Stack** implementation developed in **C** as part of a **Siemens-sponsored Graduation Project** (*Embedded Secure Ethernet Bootloader with MACsec for Automotive ECU Updates*, **Grade A+** — Ain Shams University, Computer & Systems Engineering).

## Overview

The stack provides standardized cryptographic services supporting secure communication, authentication, and **UDS-compliant (ISO 14229-1)** firmware updates over Automotive Ethernet.

## Key Features & Architecture

- **Layered AUTOSAR Crypto Stack:** Implemented **CSM** (Crypto Service Manager), **CryIf** (Crypto Interface), and **Crypto Driver** layers covering **14 of 20 services (70%)** for security access, secure boot, MACsec, and MKA.
- **Cryptographic Primitives (`mbedTLS`):** Integrated AES-CMAC, AES-GCM, and AES-ECB with a `Start / Update / Finish` job state machine for processing large firmware data blocks.
- **Random Number Generation & Key Storage:** Combined hardware **TRNG** with **NIST SP 800-90A/B CTR-DRBG** and **RFC 3394** key wrapping for persistent flash-based key storage.
- **Key Management (`IEEE 802.1AE/X`):** Structured AUTOSAR-style keys and key elements, deriving **ICK** and **KEK** from **CAK**.

## Repository Structure

```text
AUTOSAR-Crypto-Stack/
├── crpto/          # AUTOSAR Crypto Stack source code and Xcode project
├── Crypto.exe      # Compiled test executable
└── README.md
```

## Tech Stack

- **Language:** C
- **Standards:** AUTOSAR Classic, UDS (ISO 14229-1), IEEE 802.1AE/X (MACsec / MKA), NIST SP 800-90A/B, RFC 3394
- **Libraries:** mbedTLS

## Author

**Ahmed Gamal Soliman** — [LinkedIn](https://www.linkedin.com/in/ahmed-gamal-454538281/) | [GitHub](https://github.com/Ahmedgamalsoli)
