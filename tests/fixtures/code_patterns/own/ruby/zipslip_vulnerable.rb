# Sample for own-rb-zipslip: archive entries are written to disk under their own names.
require 'zip'

def unpack(file, target)
  Zip::File.open(file) do |archive|
    archive.each do |entry|
      entry.extract(File.join(target, entry.name)) # expect: own-rb-zipslip
    end
  end
end
