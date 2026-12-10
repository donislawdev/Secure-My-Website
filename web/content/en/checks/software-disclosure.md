---
title: "Software disclosure: Server and X-Powered-By"
linkTitle: Software disclosure
seoTitle: "Server and X-Powered-By header check: version disclosure"
description: "Check whether headers such as Server and X-Powered-By name your server software and its version, and how to turn the version off in nginx, Apache and PHP."
check: disclosure
headers: ["Server", "X-Powered-By"]
lead: "Many servers and frameworks announce their name and version in every response. A version helps an attacker look up known flaws, and nobody else needs it."
sources:
  - "[OWASP Secure Headers Project](https://owasp.org/www-project-secure-headers/)"
  - "[MDN: Server](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Server)"
  - "[nginx: server_tokens](https://nginx.org/en/docs/http/ngx_http_core_module.html#server_tokens)"
  - "[Apache: ServerTokens](https://httpd.apache.org/docs/current/mod/core.html#servertokens)"
---

## What the program looks at

Headers that name server software, such as `Server`, `X-Powered-By`, `X-AspNet-Version` and `X-Generator`, from the list the [OWASP Secure Headers Project](https://owasp.org/www-project-secure-headers/) keeps of headers to remove. And the `<meta name="generator">` tag that many content management systems put in the page, such as `WordPress 6.1`.

## What the program says

| Result | When |
|---|---|
| {{< status "review" >}} | A header or the generator tag shows a software version, such as `nginx/1.18.0`. It does not prove a flaw, because updates often keep the number. |
| {{< status "info" >}} | A header or the generator tag names software, such as a web server, a CDN or a CMS, without a version. That is common and gives little away. |
| {{< status "pass" >}} | No header or generator tag names the software or its version. |

This check never says {{< program "status.warning" >}}. Hiding a version does not fix an outdated server, it only makes it harder to spot from outside. Keep the software updated either way.

## What to do

Turn off version details where the header is added:

```
# nginx
server_tokens off;

# Apache
ServerTokens Prod
ServerSignature Off

# PHP, in php.ini
expose_php = Off
```

The generator tag comes from the content management system or its theme, which usually has a setting to leave it out. In WordPress, `remove_action('wp_head', 'wp_generator');` in the theme does it.

A proxy or a CDN can remove a header too. Error pages often come from another part of the server, so check an address that returns an error, such as a page that does not exist.
