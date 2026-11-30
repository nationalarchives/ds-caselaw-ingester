import io
import json
import os
import tarfile
from unittest.mock import Mock, PropertyMock, patch

import pytest
from caselawclient.models.parser_logs import ParserLog

from src.ds_caselaw_ingester import file_helpers, ingester
from src.ds_caselaw_ingester.exceptions import InvalidMetadataException
from src.ds_caselaw_ingester.parser_metadata import validate_document_processing_metadata

TDR_TARBALL_PATH = os.path.join(
    os.path.dirname(__file__),
    "../aws_examples/s3/te-editorial-out-int/TDR-2022-DNWR.tar.gz",
)

JUDGMENT_XML = b'<akomaNtoso xmlns="http://docs.oasis-open.org/legaldocml/ns/akn/3.0"><judgment/></akomaNtoso>'


def minimal_valid_metadata() -> dict:
    return {
        "parameters": {
            "PARSER": {"documentType": "judgment"},
            "TRE": {"reference": "TRE-TEST", "payload": {"xml": "test.xml"}},
        },
    }


class TestValidateDocumentProcessingMetadata:
    def test_accepts_minimal_valid_metadata(self):
        data = minimal_valid_metadata()
        assert validate_document_processing_metadata(data, consignment_reference="TEST-1") == data

    def test_rejects_non_object_metadata(self):
        with pytest.raises(InvalidMetadataException, match="Consignment Ref: TEST-2"):
            validate_document_processing_metadata([], consignment_reference="TEST-2")

    def test_rejects_missing_document_type(self):
        data = {"parameters": {"PARSER": {}}}
        with pytest.raises(InvalidMetadataException, match="documentType"):
            validate_document_processing_metadata(data, consignment_reference="TEST-3")

    def test_rejects_invalid_document_type(self):
        data = {"parameters": {"PARSER": {"documentType": "not-a-real-type"}}}
        with pytest.raises(InvalidMetadataException, match="Consignment Ref: TEST-4"):
            validate_document_processing_metadata(data, consignment_reference="TEST-4")

    def test_accepts_valid_metadata_field_timestamp(self):
        data = minimal_valid_metadata()
        data["parameters"]["PARSER"]["metadata_fields"] = [
            {
                "name": "title",
                "value": "Example",
                "source": "document",
                "timestamp": "2025-12-17T18:00:00+00:00",
            },
        ]
        validate_document_processing_metadata(data, consignment_reference="TEST-5")

    def test_rejects_invalid_metadata_field_source(self):
        data = minimal_valid_metadata()
        data["parameters"]["PARSER"]["metadata_fields"] = [
            {
                "name": "title",
                "value": "Example",
                "source": "invalid-source",
                "timestamp": "2025-12-17T18:00:00+00:00",
            },
        ]
        with pytest.raises(InvalidMetadataException, match="Consignment Ref: TEST-5b"):
            validate_document_processing_metadata(data, consignment_reference="TEST-5b")

    def test_rejects_malformed_parser_run_id_uuid(self):
        data = minimal_valid_metadata()
        data["parameters"]["PARSER"]["parser_run_id"] = "not-a-uuid"
        with pytest.raises(InvalidMetadataException, match="uuid"):
            validate_document_processing_metadata(data, consignment_reference="TEST-6")

    def test_rejects_malformed_parser_date(self):
        data = minimal_valid_metadata()
        data["parameters"]["PARSER"]["date"] = "not-a-date"
        with pytest.raises(InvalidMetadataException, match="Consignment Ref: TEST-7"):
            validate_document_processing_metadata(data, consignment_reference="TEST-7")

    def test_rejects_malformed_parser_uri(self):
        data = minimal_valid_metadata()
        data["parameters"]["PARSER"]["uri"] = "not a uri"
        with pytest.raises(InvalidMetadataException, match="Consignment Ref: TEST-8"):
            validate_document_processing_metadata(data, consignment_reference="TEST-8")

    def test_rejects_malformed_metadata_field_timestamp(self):
        data = minimal_valid_metadata()
        data["parameters"]["PARSER"]["metadata_fields"] = [
            {
                "name": "title",
                "value": "Example",
                "source": "document",
                "timestamp": "not-a-datetime",
            },
        ]
        with pytest.raises(InvalidMetadataException, match="Consignment Ref: TEST-9"):
            validate_document_processing_metadata(data, consignment_reference="TEST-9")


class TestExtractMetadata:
    def test_extract_metadata_returns_valid_metadata(self):
        with tarfile.open(TDR_TARBALL_PATH, mode="r") as tar:
            result = file_helpers.extract_metadata(tar, "TDR-2022-DNWR")

        assert result["parameters"]["PARSER"]["documentType"] == "judgment"

    def test_extract_metadata_preserves_incomplete_metadata_in_tar(self, tmp_path):
        metadata = json.dumps({"parameters": {"PARSER": {}}}).encode("utf-8")
        metadata_name = "CONSIGN/CONSIGN-metadata.json"
        tar_path = tmp_path / "invalid-metadata.tar.gz"
        with tarfile.open(tar_path, "w:gz") as tar:
            info = tarfile.TarInfo(name=metadata_name)
            info.size = len(metadata)
            tar.addfile(info, io.BytesIO(metadata))

        with tarfile.open(tar_path, mode="r") as tar:
            assert file_helpers.extract_metadata(tar, "CONSIGN") == {"parameters": {"PARSER": {}}}


class TestIngestMetadataValidation:
    @pytest.mark.parametrize("xml", [None, b"<broken", b"<error>Parser failed</error>"])
    @pytest.mark.parametrize("parser_metadata", [None, {}, {"documentType": "unknown"}])
    def test_parser_errors_do_not_require_valid_parser_metadata(self, tmp_path, xml, parser_metadata):
        metadata = minimal_valid_metadata()
        if parser_metadata is None:
            del metadata["parameters"]["PARSER"]
        else:
            metadata["parameters"]["PARSER"] = parser_metadata

        ingest = self.make_ingest(tmp_path, metadata, xml)

        assert ingest.ingested_document_type is ParserLog
        assert ingest.metadata == metadata
        assert ingest.extracted_ncn is None
        assert ingest.metadata_object.trimmed_uri is None

    def test_non_error_xml_requires_valid_metadata(self, tmp_path):
        metadata = minimal_valid_metadata()
        metadata["parameters"]["PARSER"] = {}

        with pytest.raises(InvalidMetadataException, match="documentType"):
            self.make_ingest(tmp_path, metadata, JUDGMENT_XML)

    def test_non_error_xml_accepts_valid_metadata(self, tmp_path):
        metadata = minimal_valid_metadata()

        ingest = self.make_ingest(tmp_path, metadata, JUDGMENT_XML)

        assert ingest.metadata == metadata

    @staticmethod
    def make_ingest(tmp_path, metadata, xml):
        tar_path = tmp_path / "consignment.tar.gz"
        files = {
            "CONSIGN/CONSIGN-metadata.json": json.dumps(metadata).encode("utf-8"),
            "CONSIGN/parser.log": b"Parser failed",
        }
        if xml is not None:
            files["CONSIGN/test.xml"] = xml
        with tarfile.open(tar_path, "w:gz") as tar:
            for name, contents in files.items():
                info = tarfile.TarInfo(name=name)
                info.size = len(contents)
                tar.addfile(info, io.BytesIO(contents))

        message = Mock()
        message.get_consignment_reference.return_value = "CONSIGN"
        with (
            tarfile.open(tar_path, "r") as tar,
            patch.object(ingester.Ingest, "database_location", new_callable=PropertyMock, return_value=("uuid", False)),
        ):
            return ingester.Ingest(
                message=message,
                tarfile_reader=tar,
                destination_bucket="bucket",
                destination_tar_filename=str(tar_path),
                api_client=Mock(),
                s3_client=Mock(),
                lambda_context={"aws_request_id": "test-request-id"},
            )
