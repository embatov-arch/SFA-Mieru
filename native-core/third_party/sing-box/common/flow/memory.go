package flow

type MemoryPressure uint8

const (
    MemoryPressureNone MemoryPressure = iota
    MemoryPressureWarning
    MemoryPressureCritical
)
