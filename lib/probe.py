"""Проверки SMTP/IMAP. Никогда не печатает пароли и не отправляет писем."""
import imaplib
import json
import smtplib
import socket
import ssl
import sys
from pathlib import Path


class SMTPAddressMixin:
    def __init__(self, name, address, port, **opts):
        self.address = address
        super().__init__(name, port, local_hostname=name, timeout=12, **opts)

    def _get_socket(self, host, port, timeout):
        return super()._get_socket(self.address, port, timeout)


class SMTP(SMTPAddressMixin, smtplib.SMTP):
    pass


class Submission(SMTPAddressMixin, smtplib.SMTP_SSL):
    def _get_socket(self, host, port, timeout):
        # Подключаемся к выбранному IP, но проверяем TLS по публичному имени.
        raw = socket.create_connection((self.address, port), timeout)
        try:
            return self.context.wrap_socket(raw, server_hostname=host)
        except BaseException:
            raw.close()
            raise


class IMAPS(imaplib.IMAP4_SSL):
    def __init__(self, name, address, context):
        self.address = address
        super().__init__(name, 993, ssl_context=context, timeout=12)

    def _create_socket(self, timeout):
        raw = socket.create_connection((self.address, self.port), timeout)
        try:
            return self.ssl_context.wrap_socket(raw, server_hostname=self.host)
        except BaseException:
            raw.close()
            raise


def outbound(bind):
    passed = False
    for host in ("gmail-smtp-in.l.google.com", "mx.yandex.ru"):
        try:
            addresses = socket.getaddrinfo(host, 25, socket.AF_INET, socket.SOCK_STREAM)
            with socket.create_connection(addresses[0][4], 6, (bind, 0)) as conn:
                with conn.makefile("rb") as stream:
                    if not stream.readline(512).startswith(b"220"):
                        raise RuntimeError("нет SMTP 220")
        except (OSError, RuntimeError) as err:
            print(f"Исходящий TCP/25 → {host}: {err}", file=sys.stderr)
        else:
            print(f"Исходящий TCP/25 → {host}: SMTP 220", file=sys.stderr)
            passed = True
    return passed


def mail(domain, bind, credentials):
    host = f"mail.{domain}"
    ctx = ssl.create_default_context()
    postmaster = f"postmaster@{domain}"
    password = json.loads(Path(credentials).read_text())["postmaster_password"]
    with SMTP(host, bind, 25) as smtp:
        smtp.starttls(context=ctx)
        smtp.ehlo()
    print("SMTP/25: STARTTLS и проверка сертификата OK")
    with Submission(host, bind, 465, context=ctx) as smtp:
        smtp.login(postmaster, password)
    print("SMTP/465: TLS и авторизация postmaster OK")
    with IMAPS(host, bind, ctx) as mailbox:
        mailbox.login(postmaster, password)
        if mailbox.select("INBOX", readonly=True)[0] != "OK":
            raise RuntimeError("INBOX недоступен")
    print("IMAP/993: TLS и открытие INBOX postmaster OK")


if __name__ == "__main__":
    try:
        match sys.argv[1:]:
            case ["outbound", bind]:
                sys.exit(0 if outbound(bind) else 1)
            case ["mail", domain, bind, credentials]:
                mail(domain, bind, credentials)
            case _:
                sys.exit("Неверные аргументы probe.py")
    except (OSError, ValueError, KeyError, RuntimeError, smtplib.SMTPException, imaplib.IMAP4.error) as err:
        # SMTP/IMAP-ответы при ошибках AUTH не выводим.
        sys.exit(f"Почтовая проверка оборвалась: {type(err).__name__} (детали AUTH не выводятся)")
