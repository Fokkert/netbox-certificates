from django import template
from ..permissions import object_allowed

register=template.Library()


@register.filter
def is_mapping(value):
    return isinstance(value,dict)


@register.filter
def is_sequence(value):
    return isinstance(value,(list,tuple))


@register.filter
def metadata_label(value):
    from ..labels import display_label
    import re
    words = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", str(value)).replace("_", " ")
    return display_label(words.title())


@register.simple_tag(takes_context=True)
def visible_reference(context,obj,field):
    value=getattr(obj,field,None)
    request=context.get("request")
    return value if request and value and object_allowed(request.user,value) else None


@register.simple_tag
def certificate_validity(obj):
    from django.template.loader import render_to_string
    from ..services.expiry import validity_progress
    return render_to_string("netbox_certificates/inc/validity.html", validity_progress(obj))


@register.simple_tag(takes_context=True)
def parent_object_actions(context, obj):
    """Child tables have their own actions. The page header acts on the parent."""
    from netbox.views.generic import ObjectView
    return ObjectView().get_permitted_actions(context["request"].user, model=obj)
