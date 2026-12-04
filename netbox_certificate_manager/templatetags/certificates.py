from django import template
from ..permissions import object_allowed

register=template.Library()


@register.simple_tag(takes_context=True)
def visible_reference(context,obj,field):
    value=getattr(obj,field,None)
    request=context.get("request")
    return value if request and value and object_allowed(request.user,value) else None


@register.simple_tag
def certificate_validity(obj):
    from django.utils import timezone
    from ..services.expiry import alert_trigger_at
    now=timezone.now()
    if obj.valid_from is None or obj.valid_to is None or obj.valid_from > obj.valid_to:
        return "Invalid"
    if obj.valid_from>now:
        return "Not Yet Valid"
    if obj.valid_to<now:
        return "Expired"
    threshold=alert_trigger_at(obj.valid_to,obj.trigger_unit,obj.alert_trigger) if obj.trigger_unit and obj.alert_trigger else None
    return "Expiring Soon" if threshold is not None and threshold<=now else "Valid"
