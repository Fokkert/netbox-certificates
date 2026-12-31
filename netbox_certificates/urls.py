from .operations_views import SettingsView, HistoryView, CheckRevocationView, ActivityView
from .preferences import PreferencesView
from .backup import ObjectRestoreView
from .inventory_export import InventoryExportView
from django.urls import path
from django.views.generic import RedirectView

from . import bulk_export, metadata_export, models, views, operational_views
from django.views.generic import RedirectView

app_name = "netbox_certificates"

urlpatterns = (
    path("", RedirectView.as_view(pattern_name="plugins:netbox_certificates:dashboard", permanent=False), name="home"),
    path("services/restore/", ObjectRestoreView.as_view(), {"kind": "service"}, name="service_restore"),
    path("groups/restore/", ObjectRestoreView.as_view(), {"kind": "artifactgroup"}, name="artifactgroup_restore"),
    # OVERVIEW
    path("preferences/", PreferencesView.as_view(), name="preferences"),
    path("certificate-authorities/import/", views.CACertificateImportView.as_view(), name="certificateauthority_import"),
    path("certificate-authorities/export-material/", bulk_export.CertificateAuthorityMaterialExportView.as_view(), name="certificateauthority_material_export"),
    path("dashboard/", operational_views.DashboardView.as_view(), name="dashboard"),
    path("health/refresh/", operational_views.HealthRefreshView.as_view(), name="health_refresh"),
    path("health/<int:pk>/", operational_views.HealthFindingView.as_view(), name="healthfinding"),
    path("health/findings/", ActivityView.as_view(), {"group": "findings"}, name="healthfinding_list"),
    path("health/<int:pk>/edit/", operational_views.HealthFindingEditView.as_view(), name="healthfinding_edit"),
    path("health/<int:pk>/delete/", operational_views.HealthFindingDeleteView.as_view(), name="healthfinding_delete"),
    path("health/edit/", operational_views.HealthFindingBulkEditView.as_view(), name="healthfinding_bulk_edit"),
    path("health/delete/", operational_views.HealthFindingBulkDeleteView.as_view(), name="healthfinding_bulk_delete"),
    path("health/export-archive/", metadata_export.MetadataArchiveExportView.as_view(), {"kind": "healthfinding"}, name="healthfinding_archive_export"),


    # INVENTORY: Groups
    path("groups/", views.ArtifactGroupListView.as_view(), name="artifactgroup_list"),
    path("groups/export-archive/", metadata_export.MetadataArchiveExportView.as_view(), {"kind": "artifactgroup"}, name="artifactgroup_archive_export"),
    path("groups/edit/", views.ArtifactGroupBulkEditView.as_view(), name="artifactgroup_bulk_edit"),
    path("groups/rename/", views.ArtifactGroupBulkRenameView.as_view(), name="artifactgroup_bulk_rename"),
    path("groups/delete/", views.ArtifactGroupBulkDeleteView.as_view(), name="artifactgroup_bulk_delete"),
    path("groups/add/", views.ArtifactGroupEditView.as_view(), name="artifactgroup_add"),
    path("groups/<int:pk>/", views.ArtifactGroupView.as_view(), name="artifactgroup"),
    path("groups/<int:pk>/edit/", views.ArtifactGroupEditView.as_view(), name="artifactgroup_edit"),
    path("groups/<int:pk>/delete/", views.ArtifactGroupDeleteView.as_view(), name="artifactgroup_delete"),
    path("groups/<int:pk>/changelog/", views.ArtifactObjectChangeLogView.as_view(), name="artifactgroup_changelog", kwargs={"model": models.ArtifactGroup}),

    # INVENTORY: Services
    path("services/", operational_views.ServiceListView.as_view(), name="service_list"),
    path("services/add/", operational_views.ServiceEditView.as_view(), name="service_add"),
    path("services/edit/", operational_views.ServiceBulkEditView.as_view(), name="service_bulk_edit"),
    path("services/rename/", operational_views.ServiceBulkRenameView.as_view(), name="service_bulk_rename"),
    path("services/delete/", operational_views.ServiceBulkDeleteView.as_view(), name="service_bulk_delete"),
    path("services/export-archive/", metadata_export.MetadataArchiveExportView.as_view(), {"kind": "service"}, name="service_archive_export"),
    path("services/<int:pk>/", operational_views.ServiceView.as_view(), name="service"),
    path("services/<int:pk>/edit/", operational_views.ServiceEditView.as_view(), name="service_edit"),
    path("services/<int:pk>/delete/", operational_views.ServiceDeleteView.as_view(), name="service_delete"),

    # INVENTORY: Bundles
    path("bundles/", operational_views.BundleListView.as_view(), name="bundle_list"),
    path("bundles/export-material/", bulk_export.BulkMaterialExportView.as_view(), {"kind": "bundle"}, name="bundle_material_export"),
    path("bundles/edit/", views.BundleBulkEditView.as_view(), name="bundle_bulk_edit"),
    path("bundles/rename/", views.BundleBulkRenameView.as_view(), name="bundle_bulk_rename"),
    path("bundles/delete/", views.BundleBulkDeleteView.as_view(), name="bundle_bulk_delete"),
    path("bundles/<int:pk>/", views.BundleView.as_view(), name="bundle"),
    path("bundles/<int:pk>/edit/", views.BundleEditView.as_view(), name="bundle_edit"),
    path("bundles/<int:pk>/delete/", views.BundleDeleteView.as_view(), name="bundle_delete"),
    path("bundles/<int:pk>/export/", bulk_export.SingleBundleArchiveExportView.as_view(), name="bundle_export"),
    path("bundles/<int:pk>/changelog/", views.ArtifactObjectChangeLogView.as_view(), name="bundle_changelog", kwargs={"model": models.Bundle}),

    # INVENTORY: Certificates
    path("certificates/", operational_views.CertificateListView.as_view(), name="certificate_list"),
    path("certificates/export-material/", bulk_export.BulkMaterialExportView.as_view(), {"kind": "certificate"}, name="certificate_material_export"),
    path("certificates/edit/", views.CertificateBulkEditView.as_view(), name="certificate_bulk_edit"),
    path("certificates/rename/", views.CertificateBulkRenameView.as_view(), name="certificate_bulk_rename"),
    path("certificates/delete/", views.CertificateBulkDeleteView.as_view(), name="certificate_bulk_delete"),
    path("certificates/add/", views.CertificateEditView.as_view(), name="certificate_add"),
    path("certificates/<int:pk>/", views.CertificateView.as_view(), name="certificate"),
    path("certificates/<int:pk>/edit/", views.CertificateEditView.as_view(), name="certificate_edit"),
    path("certificates/<int:pk>/delete/", views.CertificateDeleteView.as_view(), name="certificate_delete"),
    path("certificates/<int:pk>/changelog/", views.ArtifactObjectChangeLogView.as_view(), name="certificate_changelog", kwargs={"model": models.Certificate}),

    # INVENTORY: Private Keys
    path("private-keys/", operational_views.PrivateKeyListView.as_view(), name="privatekey_list"),
    path("private-keys/export-material/", bulk_export.BulkMaterialExportView.as_view(), {"kind": "privatekey"}, name="privatekey_material_export"),
    path("private-keys/edit/", views.PrivateKeyBulkEditView.as_view(), name="privatekey_bulk_edit"),
    path("private-keys/rename/", views.PrivateKeyBulkRenameView.as_view(), name="privatekey_bulk_rename"),
    path("private-keys/delete/", views.PrivateKeyBulkDeleteView.as_view(), name="privatekey_bulk_delete"),
    path("private-keys/add/", views.PrivateKeyEditView.as_view(), name="privatekey_add"),
    path("private-keys/<int:pk>/", views.PrivateKeyView.as_view(), name="privatekey"),
    path("private-keys/<int:pk>/edit/", views.PrivateKeyEditView.as_view(), name="privatekey_edit"),
    path("private-keys/<int:pk>/delete/", views.PrivateKeyDeleteView.as_view(), name="privatekey_delete"),
    path("private-keys/<int:pk>/changelog/", views.ArtifactObjectChangeLogView.as_view(), name="privatekey_changelog", kwargs={"model": models.PrivateKey}),

    # INVENTORY: CSRs
    path("csrs/", operational_views.CSRListView.as_view(), name="csr_list"),
    path("csrs/export-material/", bulk_export.BulkMaterialExportView.as_view(), {"kind": "csr"}, name="csr_material_export"),
    path("csrs/edit/", views.CSRBulkEditView.as_view(), name="csr_bulk_edit"),
    path("csrs/rename/", views.CSRBulkRenameView.as_view(), name="csr_bulk_rename"),
    path("csrs/delete/", views.CSRBulkDeleteView.as_view(), name="csr_bulk_delete"),
    path("csrs/add/", views.CSREditView.as_view(), name="csr_add"),
    path("csrs/<int:pk>/", views.CSRView.as_view(), name="csr"),
    path("csrs/<int:pk>/edit/", views.CSREditView.as_view(), name="csr_edit"),
    path("csrs/<int:pk>/delete/", views.CSRDeleteView.as_view(), name="csr_delete"),
    path("csrs/<int:pk>/changelog/", views.ArtifactObjectChangeLogView.as_view(), name="csr_changelog", kwargs={"model": models.CSR}),

    # Object links: generic many-to-many-style associations to native NetBox objects.
    path("links/", RedirectView.as_view(pattern_name="plugins:netbox_certificates:dashboard", permanent=False), name="objectlink_list"),
    path("links/add/", operational_views.ObjectLinkEditView.as_view(), name="objectlink_add"),
    path("links/edit/", operational_views.ObjectLinkBulkEditView.as_view(), name="objectlink_bulk_edit"),
    path("links/delete/", operational_views.ObjectLinkBulkDeleteView.as_view(), name="objectlink_bulk_delete"),
    path("links/export-archive/", metadata_export.MetadataArchiveExportView.as_view(), {"kind": "objectlink"}, name="objectlink_archive_export"),
    path("links/<int:pk>/", operational_views.ObjectLinkView.as_view(), name="objectlink"),
    path("links/<int:pk>/edit/", operational_views.ObjectLinkEditView.as_view(), name="objectlink_edit"),
    path("links/<int:pk>/delete/", operational_views.ObjectLinkDeleteView.as_view(), name="objectlink_delete"),

    path("export-inventory/", InventoryExportView.as_view(), name="inventory_export"),

    # OPERATIONS
    path("import/", views.UnifiedImportView.as_view(), name="import_objects"),
    path("generate-csr/", views.CSRGenerateView.as_view(), name="csr_generate"),
    path("alerts/", RedirectView.as_view(pattern_name="plugins:netbox_certificates:alertrule_list"), name="alert_settings"),
    path("alerts/rules/", operational_views.AlertRuleListView.as_view(), name="alertrule_list"),
    path("alerts/add/", operational_views.AlertRuleEditView.as_view(), name="alertrule_add"),
    path("alerts/edit/", operational_views.AlertRuleBulkEditView.as_view(), name="alertrule_bulk_edit"),
    path("alerts/rename/", operational_views.AlertRuleBulkRenameView.as_view(), name="alertrule_bulk_rename"),
    path("alerts/delete/", operational_views.AlertRuleBulkDeleteView.as_view(), name="alertrule_bulk_delete"),
    path("alerts/export-archive/", metadata_export.MetadataArchiveExportView.as_view(), {"kind": "alertrule"}, name="alertrule_archive_export"),
    path("alerts/<int:pk>/", operational_views.AlertRuleView.as_view(), name="alertrule"),
    path("alerts/<int:pk>/edit/", operational_views.AlertRuleEditView.as_view(), name="alertrule_edit"),
    path("alerts/<int:pk>/test/", operational_views.AlertRuleTestView.as_view(), name="alertrule_test"),
    path("alerts/<int:pk>/delete/", operational_views.AlertRuleDeleteView.as_view(), name="alertrule_delete"),

    path("alerts/channels/", operational_views.AlertChannelListView.as_view(), name="alertchannel_list"),
    path("alerts/channels/add/", operational_views.AlertChannelEditView.as_view(), name="alertchannel_add"),
    path("alerts/channels/edit/", operational_views.AlertChannelBulkEditView.as_view(), name="alertchannel_bulk_edit"),
    path("alerts/channels/rename/", operational_views.AlertChannelBulkRenameView.as_view(), name="alertchannel_bulk_rename"),
    path("alerts/channels/delete/", operational_views.AlertChannelBulkDeleteView.as_view(), name="alertchannel_bulk_delete"),
    path("alerts/channels/export-archive/", metadata_export.MetadataArchiveExportView.as_view(), {"kind": "alertchannel"}, name="alertchannel_archive_export"),
    path("alerts/channels/<int:pk>/", operational_views.AlertChannelView.as_view(), name="alertchannel"),
    path("alerts/channels/<int:pk>/edit/", operational_views.AlertChannelEditView.as_view(), name="alertchannel_edit"),
    path("alerts/channels/<int:pk>/test/", operational_views.AlertChannelTestView.as_view(), name="alertchannel_test"),
    path("alerts/channels/<int:pk>/delete/", operational_views.AlertChannelDeleteView.as_view(), name="alertchannel_delete"),

    path("alerts/events/", ActivityView.as_view(), {"group": "events"}, name="alertevent_list"),
    path("alerts/events/edit/", operational_views.AlertEventBulkEditView.as_view(), name="alertevent_bulk_edit"),
    path("alerts/events/delete/", operational_views.AlertEventBulkDeleteView.as_view(), name="alertevent_bulk_delete"),
    path("alerts/events/export-archive/", metadata_export.MetadataArchiveExportView.as_view(), {"kind": "alertevent"}, name="alertevent_archive_export"),
    path("alerts/events/<int:pk>/", operational_views.AlertEventView.as_view(), name="alertevent"),

    # Existing secure single-file material download.
    path("download/<str:kind>/<int:pk>/", views.DownloadArtifactView.as_view(), name="download"),
)

from . import inventory_views
urlpatterns += (
    path("certificate-authorities/", inventory_views.CertificateAuthorityListView.as_view(), name="certificateauthority_list"),
    path("certificate-authorities/add/", inventory_views.CertificateAuthorityEditView.as_view(), name="certificateauthority_add"),
    path("certificate-authorities/<int:pk>/", inventory_views.CertificateAuthorityView.as_view(), name="certificateauthority"),
    path("certificate-authorities/<int:pk>/edit/", inventory_views.CertificateAuthorityEditView.as_view(), name="certificateauthority_edit"),
    path("certificate-authorities/<int:pk>/delete/", inventory_views.CertificateAuthorityDeleteView.as_view(), name="certificateauthority_delete"),
    path("certificate-authorities/<int:pk>/changelog/", inventory_views.CertificateAuthorityChangelogView.as_view(base_template="netbox_certificates/object_subpage.html"), {"model": models.CertificateAuthority}, name="certificateauthority_changelog"),
    path("certificate-authorities/<int:pk>/journal/", inventory_views.CertificateAuthorityJournalView.as_view(base_template="netbox_certificates/object_subpage.html"), {"model": models.CertificateAuthority}, name="certificateauthority_journal"),
    path("certificate-templates/", inventory_views.CertificateTemplateListView.as_view(), name="certificatetemplate_list"),
    path("certificate-templates/add/", inventory_views.CertificateTemplateEditView.as_view(), name="certificatetemplate_add"),
    path("certificate-templates/<int:pk>/", inventory_views.CertificateTemplateView.as_view(), name="certificatetemplate"),
    path("certificate-templates/<int:pk>/edit/", inventory_views.CertificateTemplateEditView.as_view(), name="certificatetemplate_edit"),
    path("certificate-templates/<int:pk>/delete/", inventory_views.CertificateTemplateDeleteView.as_view(), name="certificatetemplate_delete"),
    path("certificate-templates/<int:pk>/changelog/", inventory_views.CertificateTemplateChangelogView.as_view(base_template="netbox_certificates/object_subpage.html"), {"model": models.CertificateTemplate}, name="certificatetemplate_changelog"),
    path("certificate-templates/<int:pk>/journal/", inventory_views.CertificateTemplateJournalView.as_view(base_template="netbox_certificates/object_subpage.html"), {"model": models.CertificateTemplate}, name="certificatetemplate_journal"),
)
urlpatterns += (
    path("certificate-authorities/<int:pk>/certificates/", inventory_views.AuthorityCertificatesView.as_view(), name="certificateauthority_certificates"),
    path("certificate-templates/<int:pk>/csrs/", inventory_views.TemplateCSRsView.as_view(), name="certificatetemplate_csrs"),
)

urlpatterns += (
    path("settings/", SettingsView.as_view(), name="settings"),
    path("settings/<slug:category>/", SettingsView.as_view(), name="settings_category"),
    path("logs/", ActivityView.as_view(), name="logs"),
    path("activity/checks/", ActivityView.as_view(), {"group": "checks"}, name="activity_checks"),
    path("activity/events/", ActivityView.as_view(), {"group": "events"}, name="activity_events"),
    path("activity/<slug:kind>/", HistoryView.as_view(), name="history"),
    path("certificates/<int:pk>/check-revocation/", CheckRevocationView.as_view(), name="certificate_check_revocation"),
)
urlpatterns += (
    path("activity/service/", HistoryView.as_view(), {"kind":"service"}, name="service_history"),
    path("activity/revocation/", HistoryView.as_view(), {"kind":"revocation"}, name="revocation_history"),
    path("activity/key/", HistoryView.as_view(), {"kind":"key"}, name="key_history"),
    path("activity/settings/", HistoryView.as_view(), {"kind":"settings"}, name="settings_history"),
)

from .object_tabs import urlpatterns as object_tab_urls
urlpatterns += tuple(object_tab_urls)
