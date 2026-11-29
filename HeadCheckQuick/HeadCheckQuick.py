import requests, pyfiglet, sys, argparse
from requests.structures import CaseInsensitiveDict

parser = argparse.ArgumentParser(
    prog="HeadCheckQuick",
    description="A quick handy tool to check for common Header Security Flaws and Leftover/Exposed Config or Secret files."
)
parser.add_argument("-u", "--url", type=str, help="Target URL, e.g https://www.example.com")
parser.add_argument("-w", "--wordlist", type=str, help="Path to your own wordlist file for flagged paths (Scanning time increases Significantly!)")

args = parser.parse_args()

print("=" * 100 + "\n")
print(pyfiglet.figlet_format("HeadCheckQuick", font="slant"))
print("=" * 100)

flaws = []

if not args.url:
    sys.stdout.write("[-] Please Enter The Target URL >> ")
    sys.stdout.flush()
    target = sys.stdin.readline().strip()
else:
    target = args.url

headers = {
    "User-Agent" : "Mozilla/5.0 (X11; Linux x86_64; rv:158.0) Gecko/20100101 Firefox/158.0"
}

secHeaders = ["Strict-Transport-Security", "X-Frame-Options", "Referrer-Policy", "Content-Security-Policy", ]
vulnHeaders = ["Server", "X-Powered-By"]
if not args.wordlist:
    expPath = [".env", ".git/HEAD", "config.php", "robots.txt"]
else:
    try:
        with open(args.wordlist, "r", encoding="utf-8") as f:
            expPath = [line.strip().lstrip("/") for line in f if line.strip()]
    except FileNotFoundError:
        print("The given wordlist file doesn't exist at the provided location.")
        sys.exit(1)

flaggedPaths = {}
print("[-] Starting Scan....")

if not target.startswith(("http://", "https://")):

    target = "https://" + target
    flaws.append(f"[X] HTTPS Check Faild:\t\t Please Use 'https' for your website. Auto Appending..")

else:
    if target.startswith("http://"):
        flaws.append(f"[X] HTTPS Check Faild:\t\t Please Use 'https' for your website.")   
    else:
        flaws.append(f"[O] HTTPS Check Passed:\t\t URL uses 'https'.")

try:

    with requests.Session() as session:
        session.headers.update(headers)
        headResp = session.head(target, timeout=5, allow_redirects=True)
        getResp = session.get(target, timeout=5, allow_redirects=True)

        if not target.endswith("/"): target += "/"

        for path in expPath:
            getPathResp = session.get((target+path), timeout=5, allow_redirects=False)

            flaggedPaths[path] = getPathResp.status_code

except Exception as e:
    sys.stdout.write(f"Error {e}: Create a Issue on the repo tool and let the owner if you cannot fix it yourself.")
    sys.stdout.flush()
    sys.exit(1)

RrawResp = getResp
Reqheaders = CaseInsensitiveDict({**headResp.headers, **getResp.headers})

if int(RrawResp.status_code) not in [200, 204, 403, 301, 302]:
    flaws.append(f"[X] Connection Failed:\t\t The URL seems to be invalid or the server didn't Respond. Status Code: {RrawResp.status_code}.")
else:
    flaws.append(f"[O] Connection Passed:\t\t Server Responded with {RrawResp.status_code}")

#print(*[header for header in RrawResp.headers], sep="\n")
for flaw in flaws:
    sys.stdout.write(flaw + "\n")
    sys.stdout.flush()
flaws = []

sys.stdout.write("[-] Checking for security header flaws.... "+ "\n")
sys.stdout.flush()

for sH in secHeaders:
    if sH not in Reqheaders:
        flaws.append(f"\t [X] Missing : {sH}")
    else:
        flaws.append(f"\t [O] Found :   {sH} = {Reqheaders.get(sH)}")

for flaw in flaws:
    sys.stdout.write(flaw + "\n")
    sys.stdout.flush()
flaws = []

sys.stdout.write("[-] Checking for info leak header flaws.... "+ "\n")
sys.stdout.flush()

for vH in vulnHeaders:
    if vH not in Reqheaders:
        flaws.append(f"\t [X] Missing : {vH}")
    else:
        flaws.append(f"\t [O] Found :   {vH} = {Reqheaders.get(vH)}")


for flaw in flaws:
    sys.stdout.write(flaw + "\n")
    sys.stdout.flush()

if len(flaggedPaths) != 0 :
    sys.stdout.write("Flagged Paths" + "\n")
    sys.stdout.flush()

    for fPath, status in flaggedPaths.items():
        if status not in [404, 410]:
            sys.stdout.write(f"{fPath} : {status}" + "\n")
    sys.stdout.flush()
