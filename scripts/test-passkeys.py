"""Passkey round trip in the webmail with a WebDriver virtual authenticator.

For each browser: password sign-in, add a passkey in Settings, sign out, sign
in with the passkey. Runs inside compose.passkeys.yaml (scripts/test-passkeys.sh).
"""

import os
import sys
import time

from selenium import webdriver
from selenium.webdriver.common.by import By
from selenium.webdriver.common.virtual_authenticator import VirtualAuthenticatorOptions
from selenium.webdriver.support.ui import WebDriverWait

URL = "https://mail.lab.test:8443/web/"
USER = os.environ["RMAIL_TEST_USER"]
PASSWORD = os.environ["RMAIL_TEST_PASSWORD"]


def start(browser):
    # The browser containers trust the lab certificate (compose.passkeys.yaml).
    options = webdriver.FirefoxOptions() if browser == "firefox" else webdriver.ChromeOptions()
    options.accept_insecure_certs = False  # Selenium's Firefox default is True
    if browser == "firefox":
        # Firefox routes WebAuthn to WebDriver virtual authenticators only with
        # its soft token on (as in its own web-platform-test profile).
        options.set_preference("security.webauth.webauthn_enable_softtoken", True)
        options.set_preference("security.webauth.webauthn_enable_usbtoken", False)
    for _ in range(60):  # the Selenium container needs a few seconds to start
        try:
            return webdriver.Remote(f"http://{browser}:4444", options=options)
        except Exception:
            time.sleep(2)
    return webdriver.Remote(f"http://{browser}:4444", options=options)


def until(driver, what, check):
    """Wait for check(); stop early with the page's error toast if one appears."""

    def step(_):
        errors = driver.find_elements(By.CSS_SELECTOR, ".mt-toast--error")
        if errors:
            raise AssertionError(f"{what}: {errors[0].text}")
        return check()

    WebDriverWait(driver, 30).until(step, f"timed out: {what}")


def signed_in(driver):
    # textContent, not .text: the name is hidden in a narrow window.
    name = driver.find_element(By.ID, "web-me-name").get_attribute("textContent")
    return not driver.find_elements(By.ID, "web-signin") and name not in ("", "Not signed in")


def run(browser):
    driver = start(browser)
    name = f"{browser}-{int(time.time())}"  # unique, so a rerun cannot match an older passkey
    try:
        auth = VirtualAuthenticatorOptions()
        auth.protocol = VirtualAuthenticatorOptions.Protocol.CTAP2
        auth.transport = VirtualAuthenticatorOptions.Transport.INTERNAL
        auth.has_resident_key = True
        auth.has_user_verification = True
        auth.is_user_verified = True
        driver.set_window_size(1400, 1000)
        driver.get(URL)
        driver.add_virtual_authenticator(auth)

        until(driver, "sign-in form", lambda: driver.find_elements(By.CSS_SELECTOR, "#web-signin input[type=email]"))
        driver.find_element(By.CSS_SELECTOR, "#web-signin input[type=email]").send_keys(USER)
        driver.find_element(By.CSS_SELECTOR, "#web-signin input[type=password]").send_keys(PASSWORD)
        driver.find_element(By.CSS_SELECTOR, "#web-signin button[type=submit]").click()
        until(driver, "password sign-in", lambda: signed_in(driver))

        driver.find_element(By.CSS_SELECTOR, '[data-action="settings"]').click()
        add = "//button[text()='Add passkey']"
        until(driver, "settings", lambda: driver.find_elements(By.XPATH, add))
        driver.find_element(By.XPATH, f"{add}/preceding-sibling::label[2]//input").send_keys(name)
        driver.find_element(By.XPATH, f"{add}/preceding-sibling::label[1]//input").send_keys(PASSWORD)
        driver.find_element(By.XPATH, add).click()
        until(driver, "passkey registration", lambda: driver.find_elements(By.XPATH, f"//span[starts-with(text(), '{name} (')]"))

        driver.execute_script("document.querySelector('[data-action=\"me\"]').click()")
        passkey = "//button[text()='Sign in with a passkey']"
        until(driver, "sign-out", lambda: driver.find_elements(By.XPATH, passkey))
        driver.find_element(By.XPATH, passkey).click()
        until(driver, "passkey sign-in", lambda: signed_in(driver))
        print(f"{browser}: passkey registration and sign-in OK ({driver.capabilities.get('browserVersion')})")
        return True
    except Exception as error:  # report every browser, then fail
        print(f"{browser}: FAILED: {error} (page {driver.current_url!r}, title {driver.title!r})")
        return False
    finally:
        driver.quit()


if __name__ == "__main__":
    results = [run(browser) for browser in ("chromium", "firefox")]
    sys.exit(0 if all(results) else 1)
