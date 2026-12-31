package openvpn

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestH_UserAddressPoolsChange(t *testing.T) {
	pool, err := newIPPool([]netip.Prefix{netip.MustParsePrefix("10.8.0.0/24")}, "subnet")
	require.NoError(t, err)
	require.NoError(t, pool.configureAddressRanges(nil))
	ben, err := pool.AllocateIPv4("ben", "")
	require.NoError(t, err)
	require.Equal(t, "10.8.0.2", ben.Client.String())
	require.True(t, pool.allows("ben", ben.Client))

	require.Error(t, pool.setUserPools(map[string][]netip.Prefix{"anna": {netip.MustParsePrefix("10.8.0.1/32")}}), "the server's own")
	require.True(t, pool.allows("ben", ben.Client), "a refused change changes nothing")

	require.NoError(t, pool.setUserPools(map[string][]netip.Prefix{"anna": {netip.MustParsePrefix("10.8.0.2/32")}}))
	require.False(t, pool.allows("ben", ben.Client), "the address is anna's now")
	require.True(t, pool.allows("anna", ben.Client))
	_, err = pool.AllocateIPv4("anna", "")
	require.ErrorIs(t, err, ErrIPPoolExhausted, "ben still has it")
	pool.Release(ben.Client)
	anna, err := pool.AllocateIPv4("anna", "")
	require.NoError(t, err)
	require.Equal(t, ben.Client, anna.Client)
	next, err := pool.AllocateIPv4("ben", "")
	require.NoError(t, err)
	require.Equal(t, "10.8.0.3", next.Client.String())
}
