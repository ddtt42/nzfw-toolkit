# Legal Notes

> These notes are general information, **not legal advice**. They were compiled from
> publicly available sources in December 2026. Consult a qualified lawyer in your
> jurisdiction before distributing firmware-related tools.

## What this project is

`nzfw` is an offline container toolkit. It does not contain keys, firmware, or
decrypted output, and it does not talk to a camera. Key material must be supplied
by the user.

## 1. Contract terms

Nikon's firmware download agreement and Software License Agreement prohibit
decompiling, disassembling, reverse engineering, or decrypting the software, and
state that it contains trade secrets.

- https://downloadcenter.nikonimglib.com/en/fw/ex_agreement.html
- https://www.nikonproductsupport.com/s/article/67?

These are contractual terms. Breach can terminate the license; enforceability
varies by jurisdiction.

## 2. Copyright and technological protection measures

- **United States**: 17 U.S.C. §1201 prohibits circumventing technological
  protection measures. §1201(f) has a limited reverse-engineering exception for
  interoperability, and the triennial exemptions (37 CFR 201.40, 2024) cover
  specific uses only; they are not a safe harbor from other laws.
  - https://www.law.cornell.edu/uscode/text/17/1201
  - https://www.federalregister.gov/documents/2024/10/28/2024-24563/
  - https://www.eff.org/issues/coders/reverse-engineering-faq
- **China**: the Copyright Law and the Computer Software Protection Regulations
  protect software and technological measures. Judicial practice commonly weighs
  three conditions for reverse engineering: lawful source, no confidentiality
  obligation, and no circumvention of copyright protection measures, with a
  legitimate purpose (interoperability, security research).
  - A published case notes that a data format is not the program itself, and that
    an encryption measure aimed at tying hardware to software may fall outside
    copyright protection: https://www.sohu.com/a/916431486_120189764
- Other jurisdictions have their own exceptions. Get local advice.

The most sensitive point for this project is that decrypting firmware may be
treated as circumventing a technological measure.

## 3. Trade secrets

Nikon asserts that its firmware contains trade secrets. Even where reverse
engineering is allowed, publishing derived secret information or circumvention
tools carries additional risk under trade-secret law (e.g., the PRC
Anti-Unfair Competition Law, the US Defend Trade Secrets Act).

## 4. Dual use

Repacking can be used to modify firmware. This project omits camera-side key
extraction and salt derivation, and requires the user to supply key material,
which reduces but does not eliminate the risk. The existence of other public
tools (for example `nikon-fw-key-tool`, GPL-3.0) is not a legal authorization.

## 5. Project posture

- No keys, firmware, or decrypted output in the repository.
- No camera I/O or key-extraction code.
- README states: research only, do not flash, not affiliated with Nikon.
- The license covers this project's code, not Nikon's firmware.

## 6. Practical checklist before publishing

1. Never paste keys, firmware, or decrypted content into the repository or issues.
2. Keep the framing as a generic container tool with user-supplied material.
3. Keep purchase and download records for the hardware and firmware.
4. Ask a local IP lawyer about your distribution plans.
5. Have a takedown-response plan (remove content if the rights holder asks).

## Sources

- Nikon firmware agreement: https://downloadcenter.nikonimglib.com/en/fw/ex_agreement.html
- Nikon Software License Agreement: https://www.nikonproductsupport.com/s/article/67?
- 17 U.S.C. §1201: https://www.law.cornell.edu/uscode/text/17/1201
- 2024 DMCA exemption rulemaking: https://www.federalregister.gov/documents/2024/10/28/2024-24563/
- EFF reverse engineering FAQ: https://www.eff.org/issues/coders/reverse-engineering-faq
- Chinese case commentary (SDF format): https://www.sohu.com/a/916431486_120189764
- Computer Software Protection Regulations: http://zw.china.com.cn/2016-05/13/content_38447684.htm
