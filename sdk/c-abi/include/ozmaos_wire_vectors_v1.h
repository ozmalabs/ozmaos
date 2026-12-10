#ifndef OZMAOS_WIRE_VECTORS_V1_H
#define OZMAOS_WIRE_VECTORS_V1_H

/* Generated contract fixture values. The JSON vector is canonical source. */
#define OZMA_VECTOR_ABI_CURRENT UINT32_C(0x0001000a)
#define OZMA_VECTOR_ABI_PREVIOUS_MINOR UINT32_C(0x00010009)
#define OZMA_VECTOR_ABI_OLDEST_SUPPORTED UINT32_C(0x00010000)
#define OZMA_VECTOR_ABI_NEWER_MINOR UINT32_C(0x0001000b)
#define OZMA_VECTOR_ABI_NEWER_MAJOR UINT32_C(0x00020000)
#define OZMA_VECTOR_STATUS_PROFILE "org.ozma.indicators/1"
#define OZMA_VECTOR_STATUS_GENERATION UINT64_C(4)
#define OZMA_VECTOR_STATUS_SEQUENCE UINT64_C(9)
#define OZMA_VECTOR_STATUS_CAPTURED_AT_MS UINT64_C(900)
#define OZMA_VECTOR_STATUS_FLAGS_V1 UINT8_C(0x05)
#define OZMA_VECTOR_STATUS_INVALID_RESERVED UINT8_C(0x08)
#define OZMA_VECTOR_OPERATION_STATUS_READ UINT32_C(30)
#define OZMA_VECTOR_OPERATION_MAPPING_BOOTSTRAP UINT32_C(31)
#define OZMA_VECTOR_OPERATION_OZMAFS_RESIDENCY_RENEW UINT32_C(32)
#define OZMA_VECTOR_OPERATION_CODE UINT32_C(5)
#define OZMA_VECTOR_OPERATION_NAME "settings_get"
#define OZMA_VECTOR_PAYLOAD_JSON "{\"key\":\"theme\"}"
#define OZMA_VECTOR_REQUEST_ID \
    "9ba5a08dba9c9e39e881b717b2152dc68ff4c12f6b059ae09ef388f9beb6e755"
#define OZMA_VECTOR_REQUEST_JSON \
    "{\"protocol_version\":1,\"request_id\":\"" OZMA_VECTOR_REQUEST_ID \
    "\",\"operation\":\"settings_get\",\"payload\":{\"key\":\"theme\"}}"
#define OZMA_VECTOR_SUCCESS_RESPONSE_JSON \
    "{\"protocol_version\":1,\"request_id\":\"" OZMA_VECTOR_REQUEST_ID \
    "\",\"result\":{\"Ok\":{\"value\":\"dark\"}}}"
#define OZMA_VECTOR_DENIED_RESPONSE_JSON \
    "{\"protocol_version\":1,\"request_id\":\"" OZMA_VECTOR_REQUEST_ID \
    "\",\"result\":{\"Err\":\"denied\"}}"

#endif
