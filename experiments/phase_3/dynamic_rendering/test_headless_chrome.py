"""Test Headless Chrome Dynamic DOM Rendering."""
import subprocess
from bs4 import BeautifulSoup

chrome_path = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
spa_html = """data:text/html,<!DOCTYPE html><html><head><title>Dynamic React App</title></head><body><div id="root"></div><script>document.getElementById("root").innerHTML = '<h1>Welcome to Dashboard</h1><a href="/home">Home</a><a href="/about">About</a><img src="/logo.png"><form action="/login"><input type="text" name="u"><button type="submit">Submit</button></form><p>Copyright 2026 Acme Corp</p>';</script></body></html>"""

res = subprocess.run([
    chrome_path, "--headless=new", "--no-sandbox", "--disable-gpu", "--dump-dom", spa_html
], capture_output=True, text=True, timeout=10)

print("Return code:", res.returncode)
rendered_html = res.stdout
soup = BeautifulSoup(rendered_html, "html.parser")
print("Rendered Title:", soup.title.string if soup.title else None)
print("Rendered Links:", len(soup.find_all("a")))
print("Rendered Images:", len(soup.find_all("img")))
print("Rendered Forms:", len(soup.find_all("form")))
print("Contains 'Copyright':", "copyright" in soup.get_text().lower())
