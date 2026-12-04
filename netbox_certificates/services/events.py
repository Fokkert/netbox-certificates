"""Minimal committed operational events for the supported NetBox event pipeline."""
from uuid import uuid4
from django.db import transaction
from django.utils import timezone
from netbox.events import EventType

EVENTS = {
    "material_imported":"Material imported", "csr_generated":"CSR generated",
    "material_accessed":"Sensitive material accessed", "relationship_changed":"Relationship changed",
    "finding_detected":"Finding detected", "finding_changed":"Finding changed",
    "revocation_checked":"Revocation checked", "service_checked":"Service checked",
    "alert_delivered":"Alert delivered", "alert_failed":"Alert failed",
    "settings_changed":"Settings changed", "rotation_completed":"Encryption rotation completed",
}


def register_events():
    for name,text in EVENTS.items():
        EventType(name="ncm_"+name,text="Certificates: "+text).register()


def emit(name,obj,*,user=None,outcome="success"):
    if name not in EVENTS or obj.pk is None:
        raise ValueError("Invalid operational event")
    from core.models import ObjectType
    from extras.events import flush_events
    event={"event_type":"ncm_"+name,"object_type":ObjectType.objects.get_for_model(obj),
        "object_id":obj.pk,"user":user,"snapshots":{},
        "data":{"id":obj.pk,"display":str(obj),"object_type":obj._meta.label_lower,
            "outcome":outcome,"timestamp":timezone.now().isoformat(),"correlation_id":uuid4().hex}}
    # No HTTP request, raw material, arbitrary evidence, or secret field values.
    transaction.on_commit(lambda:flush_events([event]))
