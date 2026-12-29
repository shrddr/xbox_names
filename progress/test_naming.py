from naming import classify
from progress import prefix


def test():
    assert prefix("ScriptNative_ENTITY_IS_ENTITY_DEAD") is None
    assert prefix("ScriptCommand_MISC__GET_ENTITY_FROM_ITEM") is None
    assert prefix("call_virtual_20") is None
    assert prefix("Camera_Update") == "Camera"
    assert prefix("Camera__Lens_Update") == "Camera__Lens"
    assert prefix("Camera__Lens__Metadata_GetStructure") == "Camera__Lens__Metadata"
    assert prefix("Camera__Lens__Metadata_Build_1234") == "Camera__Lens__Metadata"
    assert classify("RenderDrawableMode17_ctor") == (True, "numeric identifier")
    assert classify("GpuSharedBindings_AddToLookupMap5DD0") == (True, "hex offset")
    partial = [
        "CPedECS_GetC1E_5007090",
        "g_WorldSys_E0122065",
        "GlobalECS_DispatchG41",
        "g_PedDataFile382",
        "RenderDrawableBase_q20",
        "SecondaryMotionOffset138Data_PlaceIfPresent",
        "SecondaryMotionOffsetE0Record_FreeAllocation",
        "MemoryAllocator_qE8",
        "CPedECS_VisitC0F",
        "RenderPass_FlushCopyQueue52F0",
        "RenderRadar_Init_DB40",
        "Example_0xABC",
        "WorldSys_SceneStreaming_AddStep_BDFAFABB",
    ]
    full = [
        "store_dword_at_2c",
        "call_virtual_20_on_field_20",
        "HashSetU32_Assign",
        "ScriptNative_VEHICLE_ADD_MOD_ITEM_TO_VEHICLE",
        "ScriptNative_ENTITY_IS_ENTITY_DEAD",
        "ScriptCommand_ENTITY_IS_ENTITY_DEAD",
        "Rpf9Archive_FindFileNext",
        "GpuVertexElementWriter_SetElementFloat4",
        "CityHash64_Mix128To64",
        "SmallBlockAllocator16_Allocate",
        "RenderDrawableBase_ctor",
        "GraphicsVertexDeclaration_BuildD3D12InputLayout",
        "HashMap_FindOrInsertU64Entry120_B",
        "CpuTextureImage_DecodeBc6hTwoRegion",
    ]
    full.extend(f"CpuTextureImage_DecodeBc7Mode{i}Block" for i in range(8))
    partial.extend(["RenderDrawableMode3_ctor", "CpuTextureImage_DecodeBc7Mode8Block"])
    for name in partial + full:
        if classify(name)[0] != (name in partial):
            raise ValueError((name, classify(name)))


if __name__ == "__main__":
    test()
