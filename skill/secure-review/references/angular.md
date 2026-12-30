# Angular checklist

- `bypassSecurityTrust*`, `innerHTML` with user data, `ElementRef.nativeElement` writes, templates built at run time (XSS).
- `CanActivate` guards and `*ngIf` are not authorization: the server must check.
- Secrets or API keys in `environment*.ts` ship to every visitor.
- Tokens in `localStorage`; HTTP interceptors that send the token to third-party hosts.
- Cookie auth without the XSRF interceptor configured for the API's cookie and header names.
- Server-side rendering: per-user data cached in the transfer state or shared services.
- Production source maps published.
