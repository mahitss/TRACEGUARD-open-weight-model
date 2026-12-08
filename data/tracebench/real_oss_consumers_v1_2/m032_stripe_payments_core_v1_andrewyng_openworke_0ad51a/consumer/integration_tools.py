
        with httpx.Client(
            timeout=30.0, follow_redirects=not check_addresses
        ) as client:
            if check_addresses:
                if method.upper() != "GET":
                    return {"error": "address-checked requests must be GET"}
                try:
                    resp = get_checked(client, url)
                except PermissionError as exc:
                    return {"error": str(exc)}
            else:
                resp = client.request(
                    method, url, headers=headers, params=params, json=json, auth=auth
                )
            ctype = resp.headers.get("content-type", "")
            data: Any = resp.json() if "json" in ctype.lower() else resp.text
            if resp.status_code >= 400:
                return {"error": f"HTTP {resp.status_code}", "details": data}
            return {"ok": True, "data": data}
    except Exception as exc:
        return {"error": str(exc)}


class _TextExtractor(HTMLParser):
    _SKIP = {"script", "style", "noscript", "svg", "head"}

