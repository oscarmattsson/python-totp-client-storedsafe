#!/usr/bin/env python
"""
TOTP Generator

Generates ~/.otp.gz which contains the sqlite database of the secrets encrypted
using the cryptography.fernet module.

Version specifications for .otp.gz file:

# Version 1 (legacy)

-----------------------------------
| salt (16 bytes) | ciphertext... |
-----------------------------------

# Version 2

--------------------------------------
| version=2 (4 bytes) | kdf (1 byte) |
-------------------------------------------------------
| options (32 bytes) | salt (? bytes) | ciphertext... |
-------------------------------------------------------

The version number uses more bytes than necessary to help detect whether
a version is present or if the file is using the legacy format.

The length of the salt is determined by the KDF options section.

Options for PBKDF2 follows this format:

-------------------------------------------------------------------
| iterations (8 bytes) | salt_bytes (4 bytes) | unused (20 bytes) |
-------------------------------------------------------------------

Options for Argon2 follows this format:

------------------------------------------------------------------
| iterations (4 bytes) | lanes (4 bytes) | memory_cost (4 bytes) |
------------------------------------------------------------------
| salt_bytes (4 bytes) | unused (16 bytes) |
--------------------------------------------

"""

import logging
import argparse
import sys
import base64
import sqlite3
import os
import json
import struct

import hmac
from time import time
from math import floor
from urllib.parse import unquote

import gzip
from storedsafe import StoredSafe  # pyright: ignore[reportMissingTypeStubs]
from getpass import getpass
from cryptography.fernet import Fernet
from cryptography.fernet import InvalidToken
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend
from pathlib import Path
from typing import Union

VERSION = 2

KDF_PBKDF2 = 1
KDF_ARGON2 = 2

LEGACY_KDF_ALG = KDF_PBKDF2
LEGACY_KDF_OPTIONS = {
    "iterations": 390000,
}

PBKDF2_DEFAULT_OPTIONS = {
    "iterations": 1_200_000,
}
ARGON2_DEFAULT_OPTIONS = {
    "iterations": 1,
    "lanes": 4,
    "memory_cost": 64 * 1024,
}

SALT_BYTES = 16
PREFERRED_KDF = KDF_ARGON2
PREFERRED_KDF_OPTIONS = ARGON2_DEFAULT_OPTIONS


class OTPAccount:
    def __init__(
        self, name, secret, issuer="", period=30, digits=6, algorithm="SHA1", id=-1
    ):
        if not name:
            raise Exception("Missing argument: `name`")
        if not secret:
            raise Exception("Missing argument: `secret`")
        self.id = id
        self.name = name
        self.issuer = issuer
        self.secret = secret
        self.period = period
        self.digits = digits
        self.algorithm = algorithm

    @staticmethod
    def from_uri(uri: str):
        """Parse Authenticator-style URI into dict."""
        uri = unquote(uri.strip())
        if uri[:15] != "otpauth://totp/":
            return None
        [label, parameters] = uri[15:].split("?")
        arguments = dict([parameter.split("=") for parameter in parameters.split("&")])
        arguments.update({"label": label})
        otp_params = {}
        if arguments.get("issuer"):
            otp_params["name"] = arguments.get("issuer")
        if arguments.get("secret"):
            otp_params["secret"] = arguments.get("secret")
        if arguments.get("period"):
            otp_params["period"] = arguments.get("period")
        if arguments.get("digits"):
            otp_params["digits"] = arguments.get("digits")
        if arguments.get("algorithm"):
            otp_params["algorithm"] = arguments.get("algorithm")
        return OTPAccount(**otp_params)

    def __repr__(self) -> str:
        return f"<OTPAccount {self.issuer}({self.name})>"

    def __get_counter(self, current_time, period=30, padding: int = 8):
        """Get counter value for the given time."""
        i = floor(current_time / period)
        result = bytearray()
        while i != 0:
            result.append(i & 0xFF)
            i >>= 8
        return bytes(bytearray(reversed(result)).rjust(padding, b"\0"))

    def __get_hmac(self, secret, counter, algorithm="SHA1"):
        """Get HMAC value for current password."""
        return hmac.digest(secret, counter, algorithm)

    def __truncate(self, hmac_result, digits=6):
        """Truncate HMAC result to TOTP value"""
        offset = hmac_result[19] & 0xF
        bin_code = (
            (hmac_result[offset] & 0x7F) << 24
            | (hmac_result[offset + 1] & 0xFF) << 16
            | (hmac_result[offset + 2] & 0xFF) << 8
            | (hmac_result[offset + 3] & 0xFF)
        )
        return bin_code % (10**digits)

    def get_totp(self, current_time=None):
        """Get time based one-time password."""
        if current_time is None:
            current_time = time()
        secret = base64.b32decode(self.secret)
        counter = self.__get_counter(current_time, self.period)
        hmac_result = self.__get_hmac(secret, counter)
        otp = self.__truncate(hmac_result, self.digits)
        str_code = str(otp)
        while len(str_code) < self.digits:
            str_code = "0" + str_code
        return str_code


class OTPDB:
    def __init__(
        self,
        path: Union[Path, str],
        password: bytes,
        kdf_alg=PREFERRED_KDF,
        kdf_options=PREFERRED_KDF_OPTIONS,
        salt_bytes=SALT_BYTES,
    ):
        if isinstance(path, str):
            path = Path(path)
        self.path = path
        self.kdf_alg = kdf_alg
        self.kdf_options = kdf_options
        self.salt_bytes = salt_bytes
        self.password = password
        self.__open()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.close()

    def __derive_key(
        self, password: bytes, salt: bytes, alg: int, options: dict
    ) -> bytes:
        if alg == KDF_PBKDF2:
            kdf = PBKDF2HMAC(
                algorithm=hashes.SHA256(),
                length=32,
                salt=salt,
                backend=default_backend(),
                **options,
            )
        elif alg == KDF_ARGON2:
            kdf = Argon2id(
                length=32,
                salt=salt,
                ad=None,
                secret=None,
                **options,
            )
        else:
            logging.error(f"Invalid KDF algorithm: {alg}")
            sys.exit(1)
        return base64.urlsafe_b64encode(kdf.derive(password))

    def __encrypt(self, key: bytes, data: bytes) -> bytes:
        try:
            return Fernet(key).encrypt(data)
        except InvalidToken:
            logging.error("Invalid password")
            sys.exit(1)

    def __decrypt(self, key: bytes, data: bytes) -> bytes:
        try:
            return Fernet(key).decrypt(data)
        except InvalidToken:
            logging.error("Invalid password")
            sys.exit(1)

    def __init_db(self):
        if not self.con:
            logging.error("Connection to database is not established")
            sys.exit(1)
        self.con.execute("""
            CREATE TABLE accounts (
                ID INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
                NAME TEXT NOT NULL,
                ISSUER TEXT NOT NULL,
                SECRET TEXT NOT NULL,
                PERIOD INTEGER NOT NULL,
                DIGITS INTEGER NOT NULL,
                ALGORITHM TEXT NOT NULL
            )
        """)

    def __open(self):
        self.con = sqlite3.connect(":memory:")

        # No database exists, create one with default options
        if not self.path.is_file():
            password_repeat = bytes(
                getpass("No database file found, confirm password for new file: "),
                "utf-8",
            )
            if password_repeat != self.password:
                logging.error("Passwords did not match")
                sys.exit(1)
            self.__init_db()
            return

        # Decrypt and load database file into memory
        with gzip.open(self.path, "rb") as fp:
            # Check if the file is versioned or using legacy format
            version = struct.unpack("I", fp.read(4))[0]

            # .otp.gz version 2
            if version == 2:
                # Get KDF algorithm
                kdf_alg = struct.unpack("B", fp.read(1))[0]

                # Extract Argon2 options
                if kdf_alg == KDF_ARGON2:
                    (iterations, lanes, memory_cost, salt_bytes) = struct.unpack(
                        "IIII16x", fp.read(32)
                    )
                    kdf_options = {
                        "iterations": iterations,
                        "lanes": lanes,
                        "memory_cost": memory_cost,
                    }

                # Extract PBKDF2 options
                elif kdf_alg == KDF_PBKDF2:
                    (iterations, salt_bytes) = struct.unpack("LI20x", fp.read(32))
                    kdf_options = {"iterations": iterations}

                else:
                    logging.error(f"Invalid KDF algorithm: {kdf_alg}")
                    sys.exit(1)

                salt = fp.read(salt_bytes)

            # LEGACY, .otp.gz version 1
            else:
                fp.seek(0)
                salt = fp.read(16)
                kdf_alg = KDF_PBKDF2
                kdf_options = LEGACY_KDF_OPTIONS

            # Decrypt and load database
            key = self.__derive_key(self.password, salt, kdf_alg, kdf_options)
            content = self.__decrypt(key, fp.read())
            self.con.executescript(content.decode("utf-8"))

    def close(self):
        if self.con:
            salt = os.urandom(self.salt_bytes)
            key = self.__derive_key(self.password, salt, self.kdf_alg, self.kdf_options)
            content = bytes("".join(self.con.iterdump()), "utf-8")
            ciphertext = self.__encrypt(key, content)

            if self.kdf_alg == KDF_ARGON2:
                options_bytes = struct.pack(
                    "IIII16x",
                    self.kdf_options["iterations"],
                    self.kdf_options["lanes"],
                    self.kdf_options["memory_cost"],
                    self.salt_bytes,
                )
            elif self.kdf_alg == KDF_PBKDF2:
                options_bytes = struct.pack(
                    "LI20x", self.kdf_options["iterations"], self.salt_bytes
                )
            else:
                logging.error(f"Invalid KDF algorithm: {self.kdf_alg}")
                sys.exit(1)
            version_bytes = struct.pack("I", VERSION)
            alg_bytes = struct.pack("B", self.kdf_alg)

            with gzip.open(self.path, "wb") as fp:
                fp.write(version_bytes)
                fp.write(alg_bytes)
                fp.write(options_bytes)
                fp.write(salt)
                fp.write(ciphertext)
                self.con.close()
                self.con = None

    def get_all_accounts(self):
        if not self.con:
            logging.error("Connection to database is not established")
            sys.exit(1)
        cur = self.con.execute("""
            SELECT
                NAME, ISSUER, SECRET, PERIOD, DIGITS, ALGORITHM, ID
            FROM accounts
        """)
        return [
            OTPAccount(
                name=res[0],
                issuer=res[1],
                secret=res[2],
                period=res[3],
                digits=res[4],
                algorithm=res[5],
                id=res[6],
            )
            for res in cur.fetchall()
        ]

    def get_account(self, id: int):
        if not self.con:
            logging.error("Connection to database is not established")
            sys.exit(1)
        cur = self.con.execute(
            """
            SELECT
                NAME, ISSUER, SECRET, PERIOD, DIGITS, ALGORITHM, ID
            FROM accounts WHERE ID=?
        """,
            (id,),
        )
        res = cur.fetchone()
        return OTPAccount(
            name=res[0],
            issuer=res[1],
            secret=res[2],
            period=res[3],
            digits=res[4],
            algorithm=res[5],
            id=res[6],
        )

    def find_accounts(self, needle: str):
        if not self.con:
            logging.error("Connection to database is not established")
            sys.exit(1)
        cur = self.con.execute(
            """
            SELECT
                NAME, ISSUER, SECRET, PERIOD, DIGITS, ALGORITHM, ID
            FROM accounts WHERE NAME LIKE ? OR ISSUER LIKE ?
            """,
            (f"%{needle}%", f"%{needle}%"),
        )
        return [
            OTPAccount(
                name=res[0],
                issuer=res[1],
                secret=res[2],
                period=res[3],
                digits=res[4],
                algorithm=res[5],
                id=res[6],
            )
            for res in cur.fetchall()
        ]

    def add_uri(self, uri: str) -> OTPAccount:
        issuer = OTPAccount.from_uri(uri)
        if not issuer:
            logging.error(f"Invalid uri format: {uri}")
            sys.exit(1)
        self.add_account(issuer)
        return issuer

    def add_account(self, issuer: OTPAccount):
        if not self.con:
            logging.error("Connection to database is not established")
            sys.exit(1)
        self.con.execute(
            """
            INSERT INTO accounts (
                NAME, ISSUER, SECRET, PERIOD, DIGITS, ALGORITHM
            ) VALUES (
                ?, ?, ?, ?, ?, ?
            )
        """,
            (
                issuer.name,
                issuer.issuer,
                issuer.secret,
                issuer.period,
                issuer.digits,
                issuer.algorithm,
            ),
        )

    def delete_account(self, id: int):
        if not self.con:
            logging.error("Connection to database is not established")
            sys.exit(1)
        self.con.execute(
            """
            DELETE FROM accounts WHERE id=?
        """,
            (id,),
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--file", default=Path.home() / ".otp.gz")
    parser.add_argument("-f", "--find")
    parser.add_argument("-i", "--id")
    parser.add_argument("-d", "--delete")
    parser.add_argument("-A", "--all", action="store_true")
    parser.add_argument("-a", "--add", action="store_true")
    parser.add_argument("-u", "--add-uri")
    parser.add_argument("-s", "--secret", action="store_true")
    parser.add_argument("-S", "--show-secret", action="store_true")
    parser.add_argument("-c", "--config-path", default=Path.home() / ".otp.rc.json")
    args = parser.parse_args()

    if args.secret:
        secret = getpass("Enter Secret: ")
        account = OTPAccount("tmp", secret)
        print(account.get_totp())
        sys.exit(0)

    config_path = Path(args.config_path)

    pw = None
    if config_path.is_file():
        with config_path.open("r") as fp:
            config = json.load(fp)
        api = StoredSafe.from_rc(config["rc"])
        try:
            if api.check().status_code == 200:
                res = api.decrypt_object(config["id"])
                data = res.json()
                pw = data["OBJECT"][0]["crypted"][config["field"]]
        except Exception:
            logging.info("Connection to StoredSafe failed.")
    if not pw:
        pw = getpass("Enter Password: ")
    pw = bytes(pw, "utf-8")

    with OTPDB(args.file, pw) as db:
        if args.add_uri:
            issuer = db.add_uri(args.add_uri)
            logging.info(f"Added account for {issuer.name}")
        elif args.add:
            name = input("Account Name: ")
            issuer = input("Issuer: ")
            secret = getpass("Secret: ")
            account = OTPAccount(name=name, issuer=issuer, secret=secret)
            db.add_account(account)
        elif args.find:
            for account in db.find_accounts(args.find):
                print(
                    f"[{account.id}] {account.issuer}({account.name})",
                    account.get_totp(),
                )
        elif args.show_secret:
            account = db.get_account(args.id)
            print(f"[{account.id}] {account.issuer} ({account.name})", account.secret)
        elif args.id:
            account = db.get_account(args.id)
            print(
                f"[{account.id}] {account.issuer} ({account.name})", account.get_totp()
            )
        elif args.delete:
            account = db.delete_account(args.delete)
        else:
            for account in db.get_all_accounts():
                print(f"[{account.id}] {account.issuer} ({account.name})")
