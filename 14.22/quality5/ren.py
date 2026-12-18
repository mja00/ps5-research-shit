R={
6:("ifs_alloc_dev_image_buffs",.55,"strings allocDevImageBuff, ifs context"),
7:("ifs_free_dev_image_buffs",.55,"pair of alloc dev image buffs"),
8:("ifs_write_bat_entry",.55,"_writeBATEntry string, ifs block alloc table"),
}
R.update({
214:("m2storage_gc_dma_copy_block_range",.35,"geom block info plus gc packet submit/fence wait"),
215:("m2storage_copy_chunk_advance_locked",.3,"gc fence wait + chunk loop, not socket"),
216:("m2storage_chunk_submit_async_read",.35,"a53io_write_block, geom layout; not socket"),
217:("m2storage_chunk_queue_write_or_eagain",.35,"geom layout resolve block, not socket"),
218:("m2storage_copy_chunk_flush_read",.3,"same gc fence pattern as advance"),
219:("m2storage_copy_chunk_flush_write",.3,"same gc fence pattern as advance"),
228:("ifa_lookup_by_flags_and_addr",.45,"calls ifa_lookup_by_ifindex/addr_exact"),
286:("inpcb_wlock_drop_and_reset_addr",.3,"inpcb lock offset + sa6_pcb_reset_addr"),
283:("bignum_add_limbs_checked",.3,"calls bignum add helper, size checks"),
320:("link_entry_unlink_in_out_links",.4,"recursive unlink of in/out links"),
321:("link_node_unlink_in_out_links",.4,"unlink and free node links"),
})
