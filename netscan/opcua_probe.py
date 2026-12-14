"""OPC UA: ask for the endpoints, then read Server/ServerStatus/BuildInfo.

BuildInfo has ManufacturerName, ProductName, SoftwareVersion and
BuildNumber, which is exactly what an inventory needs. The endpoint list
is useful too: it shows whether the server still offers SecurityPolicy
None and anonymous login.

I use asyncua here; writing the OPC UA binary protocol myself would have
been a project on its own.
"""
import asyncio
import logging

from asyncua import Client, ua

logging.getLogger("asyncua").setLevel(logging.CRITICAL)

BUILD_INFO = {
    "manufacturerName": ua.ObjectIds.Server_ServerStatus_BuildInfo_ManufacturerName,
    "productName": ua.ObjectIds.Server_ServerStatus_BuildInfo_ProductName,
    "productUri": ua.ObjectIds.Server_ServerStatus_BuildInfo_ProductUri,
    "softwareVersion": ua.ObjectIds.Server_ServerStatus_BuildInfo_SoftwareVersion,
    "buildNumber": ua.ObjectIds.Server_ServerStatus_BuildInfo_BuildNumber,
}


async def _port_open(host, port, timeout):
    try:
        _, w = await asyncio.wait_for(asyncio.open_connection(host, port), timeout)
        w.close()
        return True
    except (OSError, asyncio.TimeoutError):
        return False


async def probe(host: str, port=4840, timeout=2.0):
    if not await _port_open(host, port, timeout):
        return None
    url = f"opc.tcp://{host}:{port}"
    out = {}
    try:
        client = Client(url, timeout=timeout)
        endpoints = await asyncio.wait_for(client.connect_and_get_server_endpoints(), timeout * 2)
        policies = sorted({e.SecurityPolicyUri.rsplit("#", 1)[-1] for e in endpoints})
        anonymous = any(t.TokenType == ua.UserTokenType.Anonymous
                        for e in endpoints for t in e.UserIdentityTokens)
        out["securityPolicies"] = policies
        out["anonymousLogin"] = anonymous
    except Exception as e:  # noqa: BLE001 - any failure just means "no answer"
        return {"opcua_error": f"no endpoint list: {type(e).__name__}"}
    try:
        client = Client(url, timeout=timeout)
        async with client:
            for name, nid in BUILD_INFO.items():
                v = await client.get_node(ua.NodeId(nid, 0)).read_value()
                out[name] = str(v).strip() if v not in (None, "") else None
    except Exception as e:  # noqa: BLE001
        out["opcua_error"] = f"BuildInfo not readable: {type(e).__name__}"
    return out
