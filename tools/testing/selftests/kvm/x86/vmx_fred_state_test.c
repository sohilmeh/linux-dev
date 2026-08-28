// SPDX-License-Identifier: GPL-2.0-only
/*
 * FRED nested VM-entry state consistency checks
 *
 * Copyright (C) 2026 Intel Corporation
 *
 * Verify that a malformed FRED MSR field in vmcs12 fails the nested VM entry,
 * for both the host and the guest FRED state.
 *
 * Per the FRED specification (346446-009US rev 8.0), sections 11.5.2.1 and
 * 11.5.2.2, and the SDM, sections 29.2.2 and 29.3.1.1, each set of FRED state
 * checks is conditioned only on the corresponding "load FRED" control:
 *
 *   If the "load FRED" VM-exit control is 1, VM entries check the host FRED
 *   state in the VMCS [...]
 *
 *   If the "load FRED" VM-entry control is 1, VM entries check the guest FRED
 *   state in the VMCS [...]
 *
 * Each check is exercised with its mode control set: that is the only case KVM
 * can be presented with for the host state (see test_host_fred_state()), and
 * it is what a 64-bit L2 uses for the guest state.
 *
 * Note this cannot attribute a rejection to KVM rather than to hardware.
 * Hardware performs the same checks on the vmcs02 entry, and KVM reflects the
 * resulting failure to L1 with the same exit reason KVM itself would report,
 * so both orderings look identical from L1.
 *
 * Each stage ends in a GUEST_SYNC() so that the host side notices a stage that
 * is never reached.
 */
#include "kvm_util.h"
#include "processor.h"
#include "test_util.h"
#include "vmx.h"

/* Not in vmx.h; see "VM-Instruction Error Numbers" in the SDM. */
#define VMXERR_ENTRY_INVALID_HOST_STATE_FIELD	8

#define EXIT_REASON_INVALID_STATE		33

/*
 * A FRED RSP must be 64-byte aligned, i.e. bits 5:0 must be zero, so this is
 * rejected by both the host-state and the guest-state checks.
 */
#define BAD_FRED_RSP				1

static void l2_guest_code(void)
{
	/* Unreachable: every VM entry in this test is expected to fail. */
	GUEST_ASSERT(0);
}

static void clear_guest_fred_state(void)
{
	/*
	 * Zero is a legal value for every FRED field, so start from a known
	 * good state rather than relying on the contents of a fresh VMCS.
	 */
	GUEST_ASSERT(!vmwrite(GUEST_IA32_FRED_CONFIG, 0));
	GUEST_ASSERT(!vmwrite(GUEST_IA32_FRED_RSP1, 0));
	GUEST_ASSERT(!vmwrite(GUEST_IA32_FRED_RSP2, 0));
	GUEST_ASSERT(!vmwrite(GUEST_IA32_FRED_RSP3, 0));
	GUEST_ASSERT(!vmwrite(GUEST_IA32_FRED_STKLVLS, 0));
	GUEST_ASSERT(!vmwrite(GUEST_IA32_FRED_SSP1, 0));
	GUEST_ASSERT(!vmwrite(GUEST_IA32_FRED_SSP2, 0));
	GUEST_ASSERT(!vmwrite(GUEST_IA32_FRED_SSP3, 0));
}

static void clear_host_fred_state(void)
{
	GUEST_ASSERT(!vmwrite(HOST_IA32_FRED_CONFIG, 0));
	GUEST_ASSERT(!vmwrite(HOST_IA32_FRED_RSP1, 0));
	GUEST_ASSERT(!vmwrite(HOST_IA32_FRED_RSP2, 0));
	GUEST_ASSERT(!vmwrite(HOST_IA32_FRED_RSP3, 0));
	GUEST_ASSERT(!vmwrite(HOST_IA32_FRED_STKLVLS, 0));
	GUEST_ASSERT(!vmwrite(HOST_IA32_FRED_SSP1, 0));
	GUEST_ASSERT(!vmwrite(HOST_IA32_FRED_SSP2, 0));
	GUEST_ASSERT(!vmwrite(HOST_IA32_FRED_SSP3, 0));
}

/*
 * The host FRED state checks must run whenever the secondary "load FRED"
 * VM-exit control is set.  Only the "host address-space size" set case is
 * exercised: nested_vmx_check_address_space_size() requires that control to
 * equal L1's own EFER.LMA, so an L1 running in 64-bit mode, as this test does,
 * cannot present the cleared case to KVM at all.
 */
static void test_host_fred_state(u32 exi_ctrls)
{
	clear_host_fred_state();
	GUEST_ASSERT(!vmwrite(SECONDARY_VM_EXIT_CONTROLS,
			      SECONDARY_VM_EXIT_SAVE_IA32_FRED |
			      SECONDARY_VM_EXIT_LOAD_IA32_FRED));
	GUEST_ASSERT(!vmwrite(HOST_IA32_FRED_RSP1, BAD_FRED_RSP));

	/* Stage 1: a misaligned host FRED RSP must be rejected. */
	vmwrite(VM_EXIT_CONTROLS, exi_ctrls | VM_EXIT_ACTIVATE_SECONDARY_CONTROLS |
				  VM_EXIT_HOST_ADDR_SPACE_SIZE);

	GUEST_ASSERT(vmlaunch());
	GUEST_ASSERT_EQ(vmreadz(VM_INSTRUCTION_ERROR),
			VMXERR_ENTRY_INVALID_HOST_STATE_FIELD);
	GUEST_SYNC(1);

	/* Restore the controls and the host FRED state for the next test. */
	vmwrite(VM_EXIT_CONTROLS, exi_ctrls);
	GUEST_ASSERT(!vmwrite(SECONDARY_VM_EXIT_CONTROLS, 0));
	clear_host_fred_state();
}

/*
 * The guest FRED state checks must run whenever the "load FRED" VM-entry
 * control is set.  Unlike a bad host-state field, which fails the VMLAUNCH
 * itself, a bad guest-state field surfaces as a VM-exit reporting
 * EXIT_REASON_INVALID_STATE.
 */
static void test_guest_fred_state(u32 ent_ctrls)
{
	clear_guest_fred_state();
	GUEST_ASSERT(!vmwrite(GUEST_IA32_FRED_RSP1, BAD_FRED_RSP));

	/* CR4.FRED must be clear so that it isn't what gets rejected. */
	vmwrite(GUEST_CR4, vmreadz(GUEST_CR4) & ~X86_CR4_FRED);

	/* Stage 2: a misaligned guest FRED RSP must be rejected. */
	vmwrite(VM_ENTRY_CONTROLS, ent_ctrls | VM_ENTRY_LOAD_IA32_FRED |
				   VM_ENTRY_IA32E_MODE);

	GUEST_ASSERT(!vmlaunch());
	GUEST_ASSERT_EQ(vmreadz(VM_EXIT_REASON),
			EXIT_REASON_INVALID_STATE | EXIT_REASON_FAILED_VMENTRY);
	GUEST_SYNC(2);

	vmwrite(VM_ENTRY_CONTROLS, ent_ctrls);
	clear_guest_fred_state();
}

static void l1_guest_code(struct vmx_pages *vmx_pages)
{
	u32 ent_ctrls, exi_ctrls;

	GUEST_ASSERT(vmx_pages->vmcs_gpa);
	GUEST_ASSERT(prepare_for_vmx_operation(vmx_pages));
	GUEST_ASSERT(load_vmcs(vmx_pages));

	prepare_vmcs(vmx_pages, l2_guest_code);

	ent_ctrls = vmreadz(VM_ENTRY_CONTROLS);
	exi_ctrls = vmreadz(VM_EXIT_CONTROLS);

	test_host_fred_state(exi_ctrls);
	test_guest_fred_state(ent_ctrls);
}

static void guest_code(struct vmx_pages *vmx_pages)
{
	l1_guest_code(vmx_pages);
	GUEST_DONE();
}

int main(int argc, char *argv[])
{
	gva_t vmx_pages_gva = 0;
	struct kvm_vcpu *vcpu;
	struct kvm_vm *vm;
	struct ucall uc;
	int stage;

	TEST_REQUIRE(kvm_cpu_has(X86_FEATURE_VMX));
	TEST_REQUIRE(kvm_cpu_has(X86_FEATURE_FRED));

	vm = vm_create_with_one_vcpu(&vcpu, guest_code);

	vcpu_alloc_vmx(vm, &vmx_pages_gva);
	vcpu_args_set(vcpu, 1, vmx_pages_gva);

	for (stage = 1;; stage++) {
		vcpu_run(vcpu);

		/*
		 * Every stage ends in a GUEST_SYNC(), so anything else means
		 * L1 did not survive the VM entry it just failed.
		 */
		TEST_ASSERT(vcpu->run->exit_reason == KVM_EXIT_IO,
			    "Wanted KVM_EXIT_IO for stage %d, got %s.  L1 did not survive a failed VM entry with invalid FRED state.",
			    stage, exit_reason_str(vcpu->run->exit_reason));

		switch (get_ucall(vcpu, &uc)) {
		case UCALL_ABORT:
			REPORT_GUEST_ASSERT(uc);
			/* NOT REACHED */
		case UCALL_SYNC:
			break;
		case UCALL_DONE:
			goto done;
		default:
			TEST_FAIL("Unknown ucall %lu", uc.cmd);
		}

		TEST_ASSERT(uc.args[1] == stage,
			    "Expected stage %d, got stage %lu",
			    stage, (ulong)uc.args[1]);
	}

done:
	TEST_ASSERT_EQ(stage, 3);

	kvm_vm_free(vm);
	return 0;
}
