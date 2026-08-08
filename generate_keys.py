from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa


OUTPUT_DIR = Path(__file__).parent

PRIVATE_KEY_PATH = OUTPUT_DIR / "private.pem"
PUBLIC_KEY_PATH = OUTPUT_DIR / "public.pem"


def main():

    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )

    public_key = private_key.public_key()

    with open(PRIVATE_KEY_PATH, "wb") as f:

        f.write(

            private_key.private_bytes(

                encoding=serialization.Encoding.PEM,

                format=serialization.PrivateFormat.PKCS8,

                encryption_algorithm=serialization.NoEncryption(),

            )

        )

    with open(PUBLIC_KEY_PATH, "wb") as f:

        f.write(

            public_key.public_bytes(

                encoding=serialization.Encoding.PEM,

                format=serialization.PublicFormat.SubjectPublicKeyInfo,

            )

        )

    print("===================================")
    print("Keys generated successfully.")
    print(f"Private : {PRIVATE_KEY_PATH}")
    print(f"Public  : {PUBLIC_KEY_PATH}")
    print("===================================")


if __name__ == "__main__":
    main()