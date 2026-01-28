# Python TOTP Client - StoredSafe

This application stores TOTP secrets in an encrypted SQLite database.  
The database is decrypted using a passphrase which can be entered manually, or fetched from StoredSafe.

## Dependencies (pip)

- storedsafe
- requests
- cryptography

## Usage

```bash
# List all stored TOTP accounts
totp

# Generate TOTP codes
totp -i1            # Account [1] in the output from list
totp -f storedsafe  # Accounts with "storedsafe" in name
totp -s             # Prompts for secret directly

# Add TOTP accounts
totp -a             # Interactively add account
totp -u             # Add account from otpauth:// URI

# Delete TOTP accounts
totp -d1            # Delete account [1] from the list

# Show help
totp -h
```

## Configuration

The application will read configuration from `~/.otp.rc.json`.

In the future, this file may also contain options for encryption and KDF parameters.

Example configuration:

```json
{
    "rc": "/home/user/.storedsafe-client.safe.rc",
    "id": "1234",
    "field": "password"
}
```

Parameter definitions:
- `rc`: Path to StoredSafe rc file (see [storedsafe/tokenhandler](https://github.com/storedsafe/tokenhandler))
- `id`: The StoredSafe object ID where the password is stored
- `field`: The field name in the StoredSafe object containing the password

## Backup Database

### ~/.otp.gz

The database is stored in `~/.otp.gz`. Make a copy of this file to create a backup.

### ~/.otp.rc.json

You may also want to backup `~/.otp.rc.json`. However, this is NOT essential to decrypting the backup later.

As long as you have the password, all other information needed to **decrypt** the file, is stored within the file itself.  

If this file adds encryption and KDF options later, they will only be used for **encryption**, not decryption.
