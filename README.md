# sage1000-decrypt

decrypts passwords stored by sage ligne 1000 in the windows registry

## context

found this during an internal pentest on an industrial network. sage ligne 1000 is a french ERP pretty common in manufacturing, agri, francophone africa. it stores the SQL Server SA password encrypted in the registry using DES with keys hardcoded in the main DLL

same keys on every installation. no per-machine derivation, no salt, nothing. a regular domain user grabs the encrypted blob from an open share, runs this tool, gets the SA password in 2 seconds flat

## the crypto

the DLL (ligne1000ole.dll, ~14 MB, delphi 2009) uses DCPcrypt2 internally with DES-CBC for the master password. three key/iv pairs sit in the .data section at fixed addresses

- pair 1: user passwords (CFB8 mode)
- pair 2: master/SA password (CBC mode) -- this is the one
- pair 3: unknown, probably legacy

the encrypted blob is 144 bytes: 16-byte header (block size, OLE timestamp, plaintext length, 0xABAB magic) followed by 128 bytes of DES-CBC ciphertext. plaintext is UTF-16LE

the tool tries all key pairs and all DES modes automatically, checks for valid UTF-16LE in the output

## how we got there

started from string xrefs to "Master password" in the disassembler, followed the data flow to the crypto dispatcher. spent a while on the wrong code path (CFB8 + key pair 1 + CoreScramble -- thats the user password path, not the master password one). the breakthrough was switching to CBC mode with pair 2 and checking for UTF-16LE patterns in the output instead of ASCII

the DLL ships the decryption key right next to the ciphertext. thats the whole vuln

full writeup with the RE walkthrough at [calif.io/research/sage1000-hardcoded-keys](https://calif.io/research/sage1000-hardcoded-keys)

## usage

```
# hex blob directly
python sage1000_decrypt.py 100000001FD3778577ADE4401C00ABAB...

# from a .reg export
python sage1000_decrypt.py --reg registry_export.reg

# extract keys from your own DLL version
python sage1000_decrypt.py --dll ligne1000ole.dll --hex 100000001FD3...
```

needs `pycryptodome`

```
pip install pycryptodome
```

for `--dll` mode also needs `pefile`

## tested on

- sage ligne 1000 v7.x
- ligne1000ole.dll 14.6 MB PE32 (delphi 2009 COM DLL)
- SQL Server 2022 Enterprise as backend
