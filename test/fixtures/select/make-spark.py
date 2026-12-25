# Makes spark.parquet next to it with PySpark 4.3, which needs Java: times in 12 bytes, as Spark writes them by default,
# and LZ4 of Hadoop, with pages so large that Hadoop writes a block in chunks and an empty block at the end. PyArrow cannot read that.
import glob, pathlib, shutil
from pyspark.sql import SparkSession, functions as F

folder = pathlib.Path(__file__).parent
spark = SparkSession.builder.master('local[1]').config('spark.ui.enabled', 'false').config('spark.sql.session.timeZone', 'UTC').getOrCreate()
frame = spark.range(4600).select(
    F.col('id').cast('int').alias('row'),
    F.when(F.col('id') % 11 == 5, None).otherwise(F.concat(F.lpad(F.col('id').cast('string'), 5, '0'), F.lit(' '), F.repeat(F.lit('ab'), (F.col('id') % 200).cast('int')))).alias('text'),
    F.when(F.col('id') % 40 != 3, None).otherwise(F.timestamp_seconds(F.col('id') * 86399 - 10**9)).alias('time')).coalesce(1)
written = folder / 'spark.dir'
# Hadoop writes in chunks what is larger than 255 KiB at once, and Spark writes at most a fifth of a page at once.
frame.write.mode('overwrite').option('compression', 'lz4').option('parquet.page.size', str(4 * 1024 * 1024)).option('parquet.enable.dictionary', 'false').parquet(str(written))
shutil.move(sorted(glob.glob(str(written / 'part-*.parquet')))[0], folder / 'spark.parquet')
shutil.rmtree(written)
spark.stop()
