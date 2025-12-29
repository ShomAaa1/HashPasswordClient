import os
import hashlib
import base64
import hmac


class HashPasswordClient:
    def __init__(self, iteration_count: int = 100_000, salt_length: int = 16):
        self.iteration_count = iteration_count
        self.salt_length = salt_length

    def hash_password(self, raw_password: str) -> str:
        """
        Хеширует пароль и возвращает строку, содержащую:
        iteration_count:salt:hash
        """
        salt = os.urandom(self.salt_length)

        hash_bytes = hashlib.pbkdf2_hmac(
            hash_name='sha256',
            password=raw_password.encode('utf-8'),
            salt=salt,
            iterations=self.iteration_count
        )

        # кодируем в base64 для удобного хранения
        salt_b64 = base64.b64encode(salt).decode()
        hash_b64 = base64.b64encode(hash_bytes).decode()

        return f"{self.iteration_count}:{salt_b64}:{hash_b64}"

    def validate_password(self, input_password: str, hashed_password: str) -> bool:
        """
        Проверяет, соответствует ли введённый пароль сохранённому хешу
        """
        try:
            iteration_count, salt_b64, hash_b64 = hashed_password.split(":")
            iteration_count = int(iteration_count)

            salt = base64.b64decode(salt_b64)
            stored_hash = base64.b64decode(hash_b64)

            new_hash = hashlib.pbkdf2_hmac(
                hash_name='sha256',
                password=input_password.encode('utf-8'),
                salt=salt,
                iterations=iteration_count
            )

            # безопасное сравнение
            return hmac.compare_digest(new_hash, stored_hash)

        except Exception:
            return False


if __name__ == "__main__":
    client = HashPasswordClient()

    password = "qwerty123"

    print("Исходный пароль:", password)

    hashed_password = client.hash_password(password)
    print("Хеш пароля:", hashed_password)

    print("Проверка правильного пароля:",
          client.validate_password("qwerty123", hashed_password))

    print("Проверка неправильного пароля:",
          client.validate_password("123456", hashed_password))
