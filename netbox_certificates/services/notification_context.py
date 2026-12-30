"""Bounded display fields shared by email and Mattermost renderers."""


def object_url(obj):
    # Requests can supply their own origin; scheduled messages omit absolute links.
    from netbox.context import current_request
    request = current_request.get()
    return request.build_absolute_uri(obj.get_absolute_url()) if request is not None else ""



def fields(obj, finding):
    values=[]
    if getattr(obj,"valid_to",None):
        values.append(("Expires",obj.valid_to.isoformat()))
        from .expiry import remaining_days
        values.append(("Days remaining", str(max(0, remaining_days(obj)))))
    evidence=finding.evidence or {}
    for key,label in (("url","Endpoint"),("reason","Reason"),("method","Method")):
        value=evidence.get(key)
        if isinstance(value,(str,int,float)) and value != "":
            values.append((label,str(value)[:500]))
    return values
