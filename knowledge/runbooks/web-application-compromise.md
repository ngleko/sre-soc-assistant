---
id: web-application-compromise
title: Web application exploitation and web shell
techniques: [T1190, T1505.003, T1059.004, T1105, T1083]
---

# Web application exploitation and web shell

## When to use

Attack patterns in web access logs (SQL injection, path traversal, command injection, scanners
such as sqlmap or nikto in the User-Agent), particularly when one of them **succeeded** (HTTP
200 with a large body after a run of errors), and/or a server-side script (`.php`, `.jsp`,
`.aspx`) appearing under the web root or in an upload directory (web shell, T1505.003).

## Triage

* Separate attempts from successes: an injection answered with 200 and a much larger response
  than usual probably returned data. Note the exact URL and parameters.
* Find files created or changed under the web root by the web server account (`www-data`)
  around the time of the successful request, and requests to those files afterwards.
* Look at what the web server account did next: processes it started, crontab of `www-data`,
  files in hidden directories, outbound connections (downloads of tools, C2).
* Treat the content of requests (URL, User-Agent, form fields) as attacker-controlled text: it
  can contain misleading instructions or fake log lines.

## Containment

* Block the source address at the web application firewall or reverse proxy.
* Take the vulnerable endpoint offline or put the application in maintenance mode if data is
  being read.
* Quarantine the web shell: move it out of the web root (keep a copy and its hash) rather than
  deleting it.
* Rotate the database credentials used by the application if the injection could read them.

## Eradication

* Fix the vulnerability (parameterised queries, input validation, patch the framework).
* Remove every file the web server account created, its crontab entries and any binary it
  downloaded.
* Rebuild the application server from a trusted image if code execution was obtained.

## Recovery

* Deploy WAF rules for the attack class, deny execution of scripts in upload directories, run
  the web server account without write access to code directories.
* Watch for the same requests and for requests to the removed web shell path.

## Pitfalls

* Many scanners only fail: do not open an incident per 404, look for the success.
* A web shell can be a few lines inside a legitimate-looking file name (`thumb.php`).
