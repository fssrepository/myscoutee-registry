package protocol

import (
	"math"
	"testing"
)

func TestRevenueAmountBoundaries(t *testing.T) {
	maximum := RevenueCurrency{CapturedMinor: MaximumRevenueMinor, NetMinor: MaximumRevenueMinor, CommissionBasisMinor: MaximumRevenueMinor, EstimatedCommissionMinor: MaximumRevenueMinor / 20, PaymentCount: MaximumRevenuePaymentCount}
	for _, c := range []RevenueCurrency{{}, maximum, {CapturedMinor: MaximumRevenueMinor, RefundedMinor: MaximumRevenueMinor}} {
		if !c.ValidAmounts() {
			t.Fatalf("valid amounts rejected: %+v", c)
		}
	}
	for _, change := range []func(*RevenueCurrency){
		func(c *RevenueCurrency) { c.CapturedMinor = math.MinInt64 },
		func(c *RevenueCurrency) { c.CapturedMinor = MaximumRevenueMinor + 1 },
		func(c *RevenueCurrency) { c.RefundedMinor = math.MinInt64 },
		func(c *RevenueCurrency) { c.RefundedMinor = c.CapturedMinor + 1 },
		func(c *RevenueCurrency) { c.NetMinor-- },
		func(c *RevenueCurrency) { c.CommissionBasisMinor-- },
		func(c *RevenueCurrency) { c.EstimatedCommissionMinor++ },
		func(c *RevenueCurrency) { c.PaymentCount = -1 },
		func(c *RevenueCurrency) { c.PaymentCount++ },
	} {
		c := maximum
		change(&c)
		if c.ValidAmounts() {
			t.Fatalf("invalid amounts accepted: %+v", c)
		}
	}
}

func TestRevenuePeriodFormat(t *testing.T) {
	if !ValidRevenuePeriod("2028-02-29") {
		t.Fatal("leap day")
	}
	for _, bad := range []string{"2027-02-29", "2028-2-29", "2028-02-9", "2028-02-29Z", "00001-02-28", "2028-02-29\n"} {
		if ValidRevenuePeriod(bad) {
			t.Fatal(bad)
		}
	}
}
