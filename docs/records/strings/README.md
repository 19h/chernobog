[← Records](../README.md)

# String records

Checkpoints of strings that exist only while a program uses them: what was read, from
which allocation, and in which order.

## Capture and use

| Record | Subject |
|---|---|
| [VMP_TEMPORAL_STRINGS](VMP_TEMPORAL_STRINGS.md) | Bytes kept at their use, before the program erases them |
| [VMP_NATIVE_READ_STRINGS](VMP_NATIVE_READ_STRINGS.md) | Strings assembled from successive scalar reads |
| [VMP_USE_SNAPSHOTS](VMP_USE_SNAPSHOTS.md) | Single reads and modeled arguments |
| [VMP_INDIRECT_USE_STRINGS](VMP_INDIRECT_USE_STRINGS.md) | Strings at an indirect call |
| [VMP_INDIRECT_USE_STRINGS_ARM64](VMP_INDIRECT_USE_STRINGS_ARM64.md) | The same on ARM64 |
| [VMP_MODELED_USE_CONTRACT](VMP_MODELED_USE_CONTRACT.md) | Which call model supplied the bytes |
| [VMP_REGION_MODELED_USE_CONTRACT](VMP_REGION_MODELED_USE_CONTRACT.md) | The same for native regions |

## Read streams

| Record | Subject |
|---|---|
| [VMP_REGION_STRINGS](VMP_REGION_STRINGS.md) | Agreement of four runs of a region |
| [VMP_PREFIX_STRINGS](VMP_PREFIX_STRINGS.md) | Strings read before a run stopped |
| [VMP_COMPLETED_READ_PREFIX](VMP_COMPLETED_READ_PREFIX.md) | A complete string followed by an incomplete suffix |
| [VMP_MULTISITE_READ_STREAMS](VMP_MULTISITE_READ_STREAMS.md) | One string, read by several instructions |
| [VMP_INTERLEAVED_READS](VMP_INTERLEAVED_READS.md) | Two strings, read alternately |
| [VMP_PERMUTED_READ_STREAMS](VMP_PERMUTED_READ_STREAMS.md) | Reads out of address order |
| [VMP_VARIABLE_READ_ORDER](VMP_VARIABLE_READ_ORDER.md) | An order that differs between runs |
| [VMP_DISJOINT_READ_STRINGS](VMP_DISJOINT_READ_STRINGS.md) | Two strings in one allocation |
| [VMP_SINGLE_READ_CORROBORATION](VMP_SINGLE_READ_CORROBORATION.md) | A string read at once must also occur in the memory trace |
| [VMP_HEAP_WRITE_STREAMS](VMP_HEAP_WRITE_STREAMS.md) | Writes to other allocations between the reads |
| [VMP_SAME_OBJECT_WRITE_STREAMS](VMP_SAME_OBJECT_WRITE_STREAMS.md) | Writes to the same allocation |
| [VMP_STACK_WRITE_READ_STREAMS](VMP_STACK_WRITE_READ_STREAMS.md) | Writes to the stack |
| [VMP_STRING_LIFECYCLE](VMP_STRING_LIFECYCLE.md) | Captures do not survive a restart of IDA |
| [VMP_PROTECTED_STRINGS](VMP_PROTECTED_STRINGS.md) | Recovery on nine protected variants |

## Static transforms

| Record | Subject |
|---|---|
| [VMP_ROTATING_STRINGS](VMP_ROTATING_STRINGS.md) | Rotate/add/XOR loops over bytes and words |
| [VMP_ROTATING_POINTER_STREAM](VMP_ROTATING_POINTER_STREAM.md) | The same with a moving source pointer |
| [VMP_ROTATING_BYTE_POINTER](VMP_ROTATING_BYTE_POINTER.md) | Executed control for byte pointers |
