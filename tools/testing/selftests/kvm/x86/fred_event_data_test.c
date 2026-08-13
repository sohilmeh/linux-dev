// SPDX-License-Identifier: GPL-2.0-only
/*
 * FRED exception event data tests
 *
 * Copyright (C) 2026, Intel, Inc.
 */
#define _GNU_SOURCE /* for program_invocation_short_name */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <asm/msr-index.h>

#include "kvm_util.h"
#include "test_util.h"
#include "processor.h"

#define FRED_STKLVL(v,l)		(_AT(unsigned long, l) << (2 * (v)))
#define FRED_CONFIG_ENTRYPOINT(p)	_AT(unsigned long, (p))

/* This address is already mapped in guest page table. */
#define FRED_VALID_RSP		0x8000

/*
 * Bad Stack: only the guest page-table mapping is provided; the
 * memslot is intentionally omitted, so there is no EPT mapping.
 * A frame push to this "bad" stack will trigger an EPT violation, and
 * because that push happens during event vectoring, KVM cannot emulate
 * it (kvm_can_emulate_event_vectoring) and exits to userspace as
 * "KVM_INTERNAL_ERROR_DELIVERY_EV" instead of handling the fault
 * itself.
 */
#define BAD_STACK_GPA		0xc0000000ul
#define BAD_STACK_SLOT		6
#define BAD_STACK_NPAGES	16
/* FRED stacks grow down; point the level-2 RSP at the top of the region. */
#define BAD_STACK_TOP		(BAD_STACK_GPA + BAD_STACK_NPAGES * 0x1000)

/* No guest-PT mapping; to trigger non-nested #PF. */
#define FRED_PF_GVA			0xe0000000ul
/* No guest-PT mapping; used for #UD's RSP to trigger nested #PF. */
#define UNMAPPED_UD_RSP		0xf0000000ul

static bool guest_is_nested;
extern char asm_fred_entrypoint[];

void fred_entry_from_kernel(struct fred_stack *stack)
{
	/*
	 * Fetch event_data (after migration) pushed in the FRED stack frame
	 * and report back to the host to verify.  Also report whether the
	 * event was an NMI, so that tests which inject several kinds of event
	 * can tell the resulting stack frames apart.
	 */
	GUEST_SYNC3(stack->event_data, !!(stack->ssx & FRED_SSX_NESTED),
		    !!(stack->ssx & FRED_SSX_NMI));
}

asm(".pushsection .text\n"
    ".type asm_fred_entrypoint, @function\n"
    ".align 4096\n"
    "asm_fred_entrypoint:\n"
    "ud2\n" /* User-level entry: unreachable in ring-0-only test. */

    ".org asm_fred_entrypoint + 256, 0xcc\n"
    PUSH_REGS
    "movq %rsp, %rdi\n"
    "call fred_entry_from_kernel\n"
    POP_REGS
    ".byte 0xf2,0x0f,0x01,0xca\n"	/* ERETS */
    ".align 4096, 0xcc\n"
    ".popsection");

static void guest_code(void)
{
	wrmsr(MSR_IA32_FRED_CONFIG,
	      FRED_CONFIG_ENTRYPOINT(asm_fred_entrypoint));

	/*
	 * Ensure #PF goes to higher level than #UD, so that nested #PF can
	 * be pushed to BAD STACK as expected.
	 */
	wrmsr(MSR_IA32_FRED_STKLVLS,
	      FRED_STKLVL(PF_VECTOR, 2) | FRED_STKLVL(UD_VECTOR, 1));

	wrmsr(MSR_IA32_FRED_RSP1, UNMAPPED_UD_RSP);
	wrmsr(MSR_IA32_FRED_RSP2, BAD_STACK_TOP);
	wrmsr(MSR_IA32_FRED_RSP3, FRED_VALID_RSP);

	set_cr4(get_cr4() | X86_CR4_FRED);

	/* Hand control back so the host can select the scenario. */
	GUEST_SYNC(true);

	if (guest_is_nested)
		asm volatile("ud2");
	else
		*(volatile u64 *)FRED_PF_GVA;
}

static void run_until_true(struct kvm_vcpu *vcpu)
{
	struct ucall uc;

	vcpu_run(vcpu);
	TEST_ASSERT_KVM_EXIT_REASON(vcpu, KVM_EXIT_IO);
	TEST_ASSERT(get_ucall(vcpu, &uc) == UCALL_SYNC && uc.args[1] == true,
				"Guest failed to reach the FRED-ready sync point");
}

static u64 inject_and_freeze(struct kvm_vm *vm, struct kvm_vcpu *vcpu,
			     bool is_nested)
{
	struct kvm_vcpu_events events;

	guest_is_nested = is_nested;
	sync_global_to_guest(vm, guest_is_nested);
	vcpu_run(vcpu);

	/*
	 * The frame pushed to the BAD STACK without memslot cannot be
	 * emulated during event vectoring, so KVM exits to userspace here
	 * instead of completing delivery.
	 */
	TEST_ASSERT(vcpu->run->exit_reason == KVM_EXIT_INTERNAL_ERROR &&
		    	vcpu->run->internal.suberror == KVM_INTERNAL_ERROR_DELIVERY_EV,
		    	"Expected DELIVERY_EV exit, got reason %u suberror %u",
		    	vcpu->run->exit_reason,
		    	vcpu->run->exit_reason == KVM_EXIT_INTERNAL_ERROR ?
			    vcpu->run->internal.suberror : 0);

	vcpu_events_get(vcpu, &events);
	TEST_ASSERT(events.flags & KVM_VCPUEVENT_VALID_FRED_STATE,
		    	"FRED state not reported by KVM");
	TEST_ASSERT_EQ(events.exception.injected, 1);
	TEST_ASSERT_EQ(events.exception.nr, PF_VECTOR);
	TEST_ASSERT_EQ(events.exception_is_nested, is_nested);
	/* The event data of a #PF is its faulting linear address */
	TEST_ASSERT(events.exception_event_data != 0,
		    	"Injected #PF has zero event data; nothing to migrate");

	return events.exception_event_data;
}

static void check_migrated_state(struct kvm_vcpu *vcpu, u64 event_data,
				 bool is_nested)
{
	struct kvm_vcpu_events events;

	vcpu_events_get(vcpu, &events);

	TEST_ASSERT(events.flags & KVM_VCPUEVENT_VALID_FRED_STATE,
		    	"FRED state not reported by KVM after migration");
	TEST_ASSERT_EQ(events.exception.injected, 1);
	TEST_ASSERT_EQ(events.exception.nr, PF_VECTOR);
	TEST_ASSERT_EQ(events.exception_event_data, event_data);
	TEST_ASSERT_EQ(events.exception_is_nested, is_nested);
}

static void resume_and_check(struct kvm_vcpu *vcpu, u64 event_data,
			     bool is_nested)
{
	struct ucall uc;

	/*
 	 * Resume the destination VM and let KVM re-inject the #PF and
	 * complete the FRED delivery.
 	 */
	vcpu_run(vcpu);
	/* fred_entry_from_kernel() triggers VMEXIT. */
	TEST_ASSERT_KVM_EXIT_REASON(vcpu, KVM_EXIT_IO);

	switch (get_ucall(vcpu, &uc)) {
	case UCALL_ABORT:
		REPORT_GUEST_ASSERT(uc);
		break;
	case UCALL_SYNC:
		TEST_ASSERT(uc.args[0] == event_data,
			    	"Wrong FRED event data, expected 0x%lx, got 0x%lx",
			    	(unsigned long)event_data, (unsigned long)uc.args[0]);
		TEST_ASSERT(uc.args[1] == is_nested,
			    	"Wrong FRED nested flag, expected %d, got %ld",
			    	is_nested, uc.args[1]);
		break;
	default:
		TEST_FAIL("Unexpected ucall %lu", uc.cmd);
	}
}

static void map_bad_stack(struct kvm_vm *vm)
{
	/*
     * Map the stack page in the guest page table but do NOT back it
     * with a memslot.
     */
	virt_map(vm, BAD_STACK_GPA, BAD_STACK_GPA, BAD_STACK_NPAGES);
}

static void fix_bad_stack(struct kvm_vm *vm)
{
	/* Fix bad stack by installing the missing memslot. */
	vm_userspace_mem_region_add(vm, VM_MEM_SRC_ANONYMOUS, BAD_STACK_GPA,
				    			BAD_STACK_SLOT, BAD_STACK_NPAGES, 0);
}

static struct kvm_vm *create_fred_vm(struct kvm_vcpu **vcpu)
{
	struct kvm_vm *vm;

	vm = __vm_create_with_vcpus(VM_SHAPE(VM_MODE_PXXVYY_4K), 1, 0,
								guest_code, vcpu);
	vm_enable_cap(vm, KVM_CAP_X86_FRED_EVENT, 1);
	map_bad_stack(vm);

	return vm;
}

static void test_migration(bool is_nested)
{
	struct kvm_x86_state *state;
	struct kvm_vcpu *vcpu;
	struct kvm_vm *vm;
	u64 event_data;

	vm = create_fred_vm(&vcpu);
	run_until_true(vcpu);

	event_data = inject_and_freeze(vm, vcpu, is_nested);
	state = vcpu_save_state(vcpu);

	kvm_vm_release(vm);

	vcpu = vm_recreate_with_one_vcpu(vm);
	vm_enable_cap(vm, KVM_CAP_X86_FRED_EVENT, 1);
	vcpu_load_state(vcpu, state);
	kvm_x86_state_cleanup(state);

	/*
	 * Before resuming the guest, fix the bad stack, to make sure the
	 * FRED frame can be properly pushed and delivered.
	 */
	fix_bad_stack(vm);

	check_migrated_state(vcpu, event_data, is_nested);
	resume_and_check(vcpu, event_data, is_nested);

	kvm_vm_free(vm);
}

/*
 * Event data that KVM should hand to the guest for an injected #PF, i.e. the
 * faulting linear address.  Page aligned and canonical, but deliberately not
 * an address the guest has mapped; the #PF is stuffed by userspace, so the
 * guest never dereferences it.
 */
#define INJECTED_PF_EVENT_DATA	0x123456789000ul

static void inject_pending_pf(struct kvm_vcpu *vcpu, u64 payload)
{
	struct kvm_vcpu_events events;

	vcpu_events_get(vcpu, &events);

	events.flags |= KVM_VCPUEVENT_VALID_PAYLOAD;
	events.exception.injected = 0;
	events.exception.pending = 1;
	events.exception.nr = PF_VECTOR;
	events.exception.has_error_code = 1;
	events.exception.error_code = 0;
	events.exception_has_payload = 1;
	events.exception_payload = payload;

	vcpu_events_set(vcpu, &events);
}

static void inject_pending_nmi(struct kvm_vcpu *vcpu)
{
	struct kvm_vcpu_events events;

	vcpu_events_get(vcpu, &events);

	events.flags |= KVM_VCPUEVENT_VALID_NMI_PENDING;
	events.nmi.pending = 1;
	events.nmi.masked = 0;

	vcpu_events_set(vcpu, &events);
}

/* Consume the FRED stack frame reported by fred_entry_from_kernel(). */
static void expect_fred_frame(struct kvm_vcpu *vcpu, bool is_nmi,
			      u64 event_data, const char *what)
{
	struct ucall uc;

	vcpu_run(vcpu);
	TEST_ASSERT_KVM_EXIT_REASON(vcpu, KVM_EXIT_IO);

	switch (get_ucall(vcpu, &uc)) {
	case UCALL_ABORT:
		REPORT_GUEST_ASSERT(uc);
		break;
	case UCALL_SYNC:
		TEST_ASSERT(uc.args[2] == is_nmi,
			    "%s: expected %s stack frame, got %s",
			    what, is_nmi ? "an NMI" : "an exception",
			    uc.args[2] ? "an NMI" : "an exception");
		TEST_ASSERT(uc.args[0] == event_data,
			    "%s: wrong FRED event data, expected 0x%lx, got 0x%lx",
			    what, (unsigned long)event_data,
			    (unsigned long)uc.args[0]);
		break;
	default:
		TEST_FAIL("%s: unexpected ucall %lu", what, uc.cmd);
	}
}

static void guest_code_injected_events(void)
{
	wrmsr(MSR_IA32_FRED_CONFIG,
	      FRED_CONFIG_ENTRYPOINT(asm_fred_entrypoint));

	/*
	 * Deliver every event on the current stack: the guest runs in ring 0
	 * at stack level 0 throughout, so FRED event delivery with a target
	 * stack level of 0 doesn't switch stacks and needs no extra mapping.
	 * The RSPs are still primed with a valid stack so that a stray event
	 * at a higher level doesn't triple fault.
	 */
	wrmsr(MSR_IA32_FRED_STKLVLS, 0);
	wrmsr(MSR_IA32_FRED_RSP1, FRED_VALID_RSP);
	wrmsr(MSR_IA32_FRED_RSP2, FRED_VALID_RSP);
	wrmsr(MSR_IA32_FRED_RSP3, FRED_VALID_RSP);

	set_cr4(get_cr4() | X86_CR4_FRED);

	/* The host injects a #PF with non-zero event data at this point. */
	GUEST_SYNC(true);

	/* And an NMI here, whose event data must be zero. */
	GUEST_SYNC(true);

	GUEST_DONE();
}

/*
 * FRED event delivery of an event injected by VM entry always takes the event
 * data from the injected-event data VMCS field, for *every* injected event, not
 * just the exceptions that define event data.  Per the FRED spec, section
 * 11.5.4:
 *
 *   For an event injected by VM entry, the event data saved is the value of the
 *   injected-event-data field in the VMCS.  This value is used instead of what
 *   is specified in Section 5.2.1 and is done for all injected events.
 *
 * and section 5.2.1 requires zero for anything other than #PF, #DB, #NM due to
 * extended feature disable, and NMI on a processor with NMI-source reporting:
 *
 *   For any other event, the event data are not currently defined and will be
 *   zero until they are.
 *
 * So verify that the event data of an injected NMI is zero even when the
 * immediately preceding injected event left a non-zero value behind.
 */
static void test_injected_event_data(void)
{
	struct kvm_vcpu *vcpu;
	struct kvm_vm *vm;

	vm = __vm_create_with_vcpus(VM_SHAPE(VM_MODE_PXXVYY_4K), 1, 0,
				    guest_code_injected_events, &vcpu);
	vm_enable_cap(vm, KVM_CAP_X86_FRED_EVENT, 1);
	vm_enable_cap(vm, KVM_CAP_EXCEPTION_PAYLOAD, -2ul);

	run_until_true(vcpu);
	inject_pending_pf(vcpu, INJECTED_PF_EVENT_DATA);
	expect_fred_frame(vcpu, false, INJECTED_PF_EVENT_DATA, "injected #PF");

	run_until_true(vcpu);
	inject_pending_nmi(vcpu);
	expect_fred_frame(vcpu, true, 0, "injected NMI");

	vcpu_run(vcpu);
	TEST_ASSERT_KVM_EXIT_REASON(vcpu, KVM_EXIT_IO);
	TEST_ASSERT_EQ(get_ucall(vcpu, NULL), UCALL_DONE);

	kvm_vm_free(vm);
}

/*
 * FRED event context is only save/restore-able if KVM can virtualize FRED, so
 * verify that KVM advertises and accepts KVM_CAP_X86_FRED_EVENT if and only if
 * FRED is supported.  Note, the capability is gated on KVM's FRED support, not
 * on the vCPU model, i.e. can't be tested by hiding FRED from the guest.
 */
static void test_fred_event_cap(void)
{
	bool fred_supported = kvm_cpu_has(X86_FEATURE_FRED);
	struct kvm_vm *vm;
	int r;

	TEST_ASSERT(!!kvm_has_cap(KVM_CAP_X86_FRED_EVENT) == fred_supported,
		    "KVM_CAP_X86_FRED_EVENT %sadvertised, but FRED is %ssupported",
		    kvm_has_cap(KVM_CAP_X86_FRED_EVENT) ? "" : "not ",
		    fred_supported ? "" : "not ");

	vm = vm_create_barebones();

	r = __vm_enable_cap(vm, KVM_CAP_X86_FRED_EVENT, 1);
	if (fred_supported)
		TEST_ASSERT(!r, "Enabling KVM_CAP_X86_FRED_EVENT failed, r = %d, errno = %d",
			    r, errno);
	else
		TEST_ASSERT(r < 0 && errno == EINVAL,
			    "Enabling KVM_CAP_X86_FRED_EVENT without FRED should fail with EINVAL, r = %d, errno = %d",
			    r, errno);

	kvm_vm_free(vm);
}

int main(int argc, char *argv[])
{
	test_fred_event_cap();

	TEST_REQUIRE(kvm_cpu_has(X86_FEATURE_FRED));
	TEST_REQUIRE(kvm_has_cap(KVM_CAP_X86_FRED_EVENT));

	test_migration(false);
	test_migration(true);
	test_injected_event_data();

	return 0;
}
